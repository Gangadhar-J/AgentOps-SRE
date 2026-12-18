from datetime import datetime, timezone
import hashlib
import re
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

SignalSource = Literal["prometheus", "loki", "kubernetes"]
SignalSeverity = Literal["INFO", "WARNING", "ERROR", "CRITICAL"]
ClusterStatus = Literal["OPEN", "UPDATED", "RESOLVED"]
TemporalRelationship = Literal["PRECEDED_INCIDENT", "CONCURRENT_WITH_INCIDENT", "FOLLOWED_INCIDENT"]

SEVERITY_RANK: Dict[str, int] = {
    "INFO": 1,
    "WARNING": 2,
    "ERROR": 3,
    "CRITICAL": 4,
}

_SECRET_KEY_PATTERN = re.compile(
    r"(secret|token|password|passwd|api[_-]?key|authorization|bearer|credential|private[_-]?key)",
    re.IGNORECASE,
)


def normalize_utc_timestamp(value: Optional[Any]) -> str:
    """Normalize datetime, epoch float/int, or ISO-8601 string into UTC ISO-8601 string."""
    if value is None or value == "":
        return datetime.now(timezone.utc).isoformat()
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc).isoformat()
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, (int, float)):
        # Detect nanoseconds vs seconds heuristically
        ts = float(value)
        if ts > 1e15:
            ts /= 1e9
        elif ts > 1e12:
            ts /= 1e3
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return datetime.now(timezone.utc).isoformat()
        # Handle Loki nanosecond epoch strings
        if raw.isdigit() and len(raw) >= 16:
            return datetime.fromtimestamp(int(raw) / 1e9, tz=timezone.utc).isoformat()
        if raw.isdigit() and len(raw) >= 10:
            return datetime.fromtimestamp(int(raw), tz=timezone.utc).isoformat()
        normalized = raw.replace("Z", "+00:00")
        # Handle Go/Prometheus fractional seconds longer than 6 digits
        normalized = re.sub(r"(\.\d{6})\d+", r"\1", normalized)
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    raise ValueError(f"Unsupported timestamp value: {value!r}")


def parse_utc_datetime(value: str) -> datetime:
    """Parse an ISO-8601 string into a timezone-aware UTC datetime."""
    return datetime.fromisoformat(normalize_utc_timestamp(value))


def normalize_severity(value: Optional[str]) -> SignalSeverity:
    """Map heterogeneous source severities onto canonical SignalSeverity literals."""
    if not value:
        return "WARNING"
    upper = str(value).strip().upper()
    if upper in ("CRITICAL", "FATAL", "P1", "SEV1", "EMERGENCY", "ALERT"):
        return "CRITICAL"
    if upper in ("ERROR", "ERR", "HIGH", "MAJOR", "P2", "SEV2"):
        return "ERROR"
    if upper in ("WARNING", "WARN", "MEDIUM", "MINOR", "P3", "SEV3"):
        return "WARNING"
    if upper in ("INFO", "INFORMATIONAL", "NORMAL", "LOW", "DEBUG", "P4", "SEV4"):
        return "INFO"
    return "WARNING"


def max_severity(severities: List[str]) -> SignalSeverity:
    """Return the highest severity level across a collection of signals."""
    best: SignalSeverity = "INFO"
    best_rank = 0
    for sev in severities:
        norm = normalize_severity(sev)
        rank = SEVERITY_RANK.get(norm, 0)
        if rank > best_rank:
            best = norm
            best_rank = rank
    return best


def sanitize_dict(data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Strip or redact secret-bearing keys and credential-shaped strings."""
    if not data or not isinstance(data, dict):
        return {}
    clean: Dict[str, Any] = {}
    for key, val in data.items():
        k_str = str(key)
        if _SECRET_KEY_PATTERN.search(k_str):
            clean[k_str] = "[REDACTED]"
        elif isinstance(val, dict):
            clean[k_str] = sanitize_dict(val)
        elif isinstance(val, list):
            clean[k_str] = [
                sanitize_dict(item) if isinstance(item, dict) else _sanitize_scalar(item)
                for item in val
            ]
        else:
            clean[k_str] = _sanitize_scalar(val)
    return clean


def _sanitize_scalar(val: Any) -> Any:
    if isinstance(val, str):
        if val.startswith("Bearer ") or (
            len(val) > 32 and any(marker in val for marker in ("AIza", "sk-", "ghp_", "AKIA"))
        ):
            return "[REDACTED]"
        # Truncate overly large values to bound DB row size
        if len(val) > 2048:
            return val[:2045] + "..."
    return val


def sanitize_text(text: Optional[str], max_length: int = 1024) -> str:
    """Sanitize a free-form description string against bearer tokens and huge payloads."""
    if not text:
        return ""
    cleaned = str(text).strip()
    cleaned = re.sub(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*", "Bearer [REDACTED]", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"(api[_-]?key|token|password|secret)\s*[:=]\s*\S+", r"\1=[REDACTED]", cleaned, flags=re.IGNORECASE)
    if len(cleaned) > max_length:
        return cleaned[: max_length - 3] + "..."
    return cleaned


def deterministic_signal_id(
    source: str,
    signal_type: str,
    cluster: str,
    namespace: str,
    workload: str,
    identity_key: str,
) -> str:
    """Generate a stable, collision-resistant deterministic signal ID."""
    canonical = "|".join([
        source.strip().lower(),
        signal_type.strip().lower(),
        cluster.strip().lower(),
        namespace.strip().lower(),
        workload.strip().lower(),
        identity_key.strip(),
    ])
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
    return f"sig-{source.strip().lower()[:4]}-{digest}"


def deterministic_incident_id(correlation_key: str) -> str:
    """Generate a stable incident cluster ID from a canonical correlation group key."""
    digest = hashlib.sha256(correlation_key.encode("utf-8")).hexdigest()[:12]
    return f"inc-corr-{digest}"


class EvidenceReference(BaseModel):
    """Pointer to original telemetry evidence without discarding source context."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: SignalSource
    ref_type: str = Field(..., description="e.g. alert, promql, logql, k8s_event, pod_status")
    query_or_path: str = Field(..., description="Original alert identity, PromQL/LogQL query, or K8s resource path")
    external_id: Optional[str] = Field(default=None, description="Fingerprint, request_id, or resource UID if available")
    timestamp: Optional[str] = None


class IncidentSignal(BaseModel):
    """Normalized signal collected from Prometheus, Loki, or Kubernetes."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    signal_id: str = Field(..., min_length=1, max_length=128)
    source: SignalSource
    signal_type: str = Field(..., min_length=1, max_length=128)
    severity: SignalSeverity = "WARNING"
    service: str = Field(default="unknown", min_length=1, max_length=128)
    namespace: str = Field(default="default", min_length=1, max_length=63)
    workload: str = Field(default="unknown", min_length=1, max_length=128)
    cluster: str = Field(default="local-cluster", min_length=1, max_length=128)
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    description: str = Field(default="")
    evidence_reference: Dict[str, Any] = Field(default_factory=dict)
    labels: Dict[str, str] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("timestamp", mode="before")
    @classmethod
    def _validate_timestamp(cls, v: Any) -> str:
        return normalize_utc_timestamp(v)

    @field_validator("severity", mode="before")
    @classmethod
    def _validate_severity(cls, v: Any) -> str:
        return normalize_severity(str(v) if v is not None else None)

    @field_validator("service", "namespace", "workload", "cluster", mode="before")
    @classmethod
    def _normalize_scope(cls, v: Any) -> str:
        if v is None or not str(v).strip():
            return "unknown"
        return str(v).strip().lower()

    @field_validator("description", mode="before")
    @classmethod
    def _clean_description(cls, v: Any) -> str:
        return sanitize_text(str(v) if v is not None else "")

    @field_validator("labels", mode="before")
    @classmethod
    def _clean_labels(cls, v: Any) -> Dict[str, str]:
        if not v or not isinstance(v, dict):
            return {}
        sanitized = sanitize_dict(v)
        return {str(k): str(val) for k, val in sanitized.items()}

    @field_validator("evidence_reference", "metadata", mode="before")
    @classmethod
    def _clean_dicts(cls, v: Any) -> Dict[str, Any]:
        return sanitize_dict(v)


class DeploymentEvent(BaseModel):
    """Observed Kubernetes deployment or ReplicaSet rollout event."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    deployment_event_id: str = Field(..., min_length=1, max_length=128)
    deployment_id: str = Field(..., min_length=1, max_length=256)
    cluster: str = Field(default="local-cluster")
    namespace: str = Field(default="default")
    workload: str = Field(..., min_length=1, max_length=128)
    service: Optional[str] = None
    deployment_timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    version_or_revision: str = Field(default="unknown")
    image: Optional[str] = None
    source: str = Field(default="kubernetes")
    metadata: Dict[str, Any] = Field(default_factory=dict)

    @field_validator("deployment_timestamp", mode="before")
    @classmethod
    def _validate_ts(cls, v: Any) -> str:
        return normalize_utc_timestamp(v)

    @field_validator("cluster", "namespace", "workload", mode="before")
    @classmethod
    def _normalize_scope(cls, v: Any) -> str:
        return str(v or "unknown").strip().lower()

    @field_validator("metadata", mode="before")
    @classmethod
    def _clean_meta(cls, v: Any) -> Dict[str, Any]:
        return sanitize_dict(v)


class DeploymentAssociation(BaseModel):
    """
    Temporal link between an observed DeploymentEvent and an IncidentCluster.
    Explicitly records temporal correlation rather than confirmed causation.
    """
    model_config = ConfigDict(frozen=True, extra="forbid")

    deployment_event_id: str
    deployment_id: str
    workload: str
    namespace: str
    deployment_timestamp: str
    version_or_revision: str
    image: Optional[str] = None
    temporal_relationship: TemporalRelationship
    delta_seconds: float = Field(..., description="incident.first_seen - deployment_timestamp in seconds")
    causation_confirmed: Literal[False] = False
    explanation: str


class CorrelationReason(BaseModel):
    """Structured explanation for why signals were grouped into a cluster."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    rule: str
    dimension: str
    explanation: str
    signal_ids: List[str] = Field(default_factory=list)


class IncidentCluster(BaseModel):
    """Deterministic group of correlated IncidentSignals."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    incident_id: str = Field(..., min_length=1, max_length=128)
    title: str
    severity: SignalSeverity = "WARNING"
    status: ClusterStatus = "OPEN"
    affected_services: List[str] = Field(default_factory=list)
    affected_workloads: List[str] = Field(default_factory=list)
    first_seen: str
    last_seen: str
    signal_count: int = Field(..., ge=1)
    original_signal_ids: List[str] = Field(default_factory=list)
    evidence_references: List[Dict[str, Any]] = Field(default_factory=list)
    correlation_reasons: List[str] = Field(default_factory=list)
    deployment_associations: List[DeploymentAssociation] = Field(default_factory=list)
    created_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    # Optional expanded views for detail API
    signals: List[IncidentSignal] = Field(default_factory=list)

    @field_validator("first_seen", "last_seen", "created_at", "updated_at", mode="before")
    @classmethod
    def _validate_ts(cls, v: Any) -> str:
        return normalize_utc_timestamp(v)


class SourceCollectionStatus(BaseModel):
    """Real availability and outcome report for a single telemetry source."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    source: SignalSource
    available: bool
    signals_collected: int = 0
    error: Optional[str] = None
    duration_ms: float = 0.0


class CorrelationEvent(BaseModel):
    """Ordered SSE-compatible event emitted during correlation runs."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: int
    event_type: str
    incident_id: Optional[str] = None
    message: str
    payload: Optional[Dict[str, Any]] = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class CorrelationRunSummary(BaseModel):
    """Summary returned after a deterministic correlation execution."""
    model_config = ConfigDict(frozen=True, extra="forbid")

    run_id: str
    window_seconds: int
    lookback_seconds: int
    signals_collected: int
    signals_persisted: int
    signals_deduplicated: int
    deployments_collected: int
    clusters_created: int
    clusters_updated: int
    clusters_total: int
    source_status: List[SourceCollectionStatus] = Field(default_factory=list)
    incident_ids: List[str] = Field(default_factory=list)
    duration_ms: float = 0.0
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

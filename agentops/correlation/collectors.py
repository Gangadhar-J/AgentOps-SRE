import hashlib
import logging
import re
import time
from typing import Any, Dict, List, Optional, Tuple

from agentops.clients.kubernetes import KubernetesInvestigationClient
from agentops.clients.loki import LokiClient
from agentops.clients.prometheus import PrometheusClient
from agentops.config import settings
from agentops.correlation.models import (
    DeploymentEvent,
    IncidentSignal,
    SourceCollectionStatus,
    deterministic_signal_id,
    normalize_severity,
    normalize_utc_timestamp,
    sanitize_dict,
    sanitize_text,
)

logger = logging.getLogger("agentops.correlation.collectors")

# Standard K8s pod/replicaset suffix patterns (e.g. my-app-7d4b9c8b7f-x9w2z -> my-app)
_POD_HASH_SUFFIX = re.compile(r"-[a-f0-9]{8,10}-[a-z0-9]{5}$")
_RS_HASH_SUFFIX = re.compile(r"-[a-f0-9]{8,10}$")
_STATEFULSET_SUFFIX = re.compile(r"-\d+$")

# Dynamic tokens stripped when fingerprinting repeated log lines into a pattern
_UUID_REGEX = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_HEX_TOKEN_REGEX = re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE)
_NUM_TOKEN_REGEX = re.compile(r"\b\d+\b")

# Scheduling / pod failure reasons captured as Kubernetes incident signals
_INTERESTING_K8S_REASONS = {
    "BackOff",
    "CrashLoopBackOff",
    "Failed",
    "FailedScheduling",
    "FailedMount",
    "FailedCreatePodSandBox",
    "ImagePullBackOff",
    "ErrImagePull",
    "OOMKilled",
    "Unhealthy",
    "Evicted",
    "Killed",
    "NodeNotReady",
    "ProbeWarning",
    "DeadlineExceeded",
}


def infer_workload_name(resource_name: Optional[str], object_kind: Optional[str] = None) -> str:
    """
    Infer the logical workload name from a Kubernetes Pod, ReplicaSet, or Deployment name.
    Does not hardcode any specific service name.
    """
    if not resource_name:
        return "unknown"
    name = str(resource_name).strip().lower()
    kind = (object_kind or "").strip().lower()
    if kind == "deployment":
        return name
    if kind == "pod" or not kind:
        stripped = _POD_HASH_SUFFIX.sub("", name)
        if stripped != name:
            return stripped
    if kind in ("replicaset", "pod", ""):
        stripped = _RS_HASH_SUFFIX.sub("", name)
        if stripped != name:
            return stripped
    if kind == "statefulset" or kind == "pod":
        stripped = _STATEFULSET_SUFFIX.sub("", name)
        if stripped != name:
            return stripped
    return name


def fingerprint_log_pattern(message: str, error_type: Optional[str] = None) -> str:
    """
    Create a stable fingerprint for repeated error log entries by stripping
    ephemeral IDs, UUIDs, numbers, and hex addresses.
    """
    base = (error_type or "").strip().lower()
    norm_msg = _UUID_REGEX.sub("<uuid>", (message or "").strip().lower())
    norm_msg = _HEX_TOKEN_REGEX.sub("<hex>", norm_msg)
    norm_msg = _NUM_TOKEN_REGEX.sub("<n>", norm_msg)
    norm_msg = re.sub(r"\s+", " ", norm_msg)[:160]
    raw = f"{base}|{norm_msg}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]


# Volatile or ingestion-path-specific labels excluded from canonical alert identity
_VOLATILE_ALERT_LABELS = frozenset({
    "severity",
    "alertstate",
    "monitor",
    "prometheus",
    "prometheus_replica",
    "replica",
})


def canonical_alert_identity(
    alert_name: str,
    labels: Dict[str, Any],
) -> str:
    """
    Build a path-independent canonical identity for a Prometheus/Alertmanager alert.
    Uses alert name plus sorted stable identifying labels so the exact same logical
    alert arriving from Prometheus /api/v1/alerts and Alertmanager webhooks produces
    the same signal_id, while distinct alerts (different labels/pods/instances/names)
    remain distinct.
    """
    norm_name = alert_name.strip().lower()
    core_items = []
    for k, v in sorted(labels.items(), key=lambda kv: str(kv[0]).strip().lower()):
        k_norm = str(k).strip().lower()
        if not k_norm or k_norm in _VOLATILE_ALERT_LABELS or k_norm == "alertname":
            continue
        if v is None:
            continue
        v_norm = str(v).strip()
        if not v_norm:
            continue
        core_items.append(f"{k_norm}={v_norm}")
    return f"alert:{norm_name}|{','.join(core_items)}"


class SignalNormalizer:
    """Pure, deterministic transformers from raw source records to IncidentSignal / DeploymentEvent."""

    @staticmethod
    def from_prometheus_alert(
        alert: Dict[str, Any],
        cluster: Optional[str] = None,
        ingestion_path: str = "prometheus_api",
    ) -> Optional[IncidentSignal]:
        if not isinstance(alert, dict):
            return None
        labels = alert.get("labels") or {}
        if not isinstance(labels, dict):
            labels = {}
        annotations = alert.get("annotations") or {}
        if not isinstance(annotations, dict):
            annotations = {}

        alert_name = str(labels.get("alertname") or labels.get("alert_name") or "").strip()
        if not alert_name:
            return None

        namespace = str(
            labels.get("namespace") or labels.get("kubernetes_namespace") or "default"
        ).strip().lower()
        workload = str(
            labels.get("workload")
            or labels.get("deployment")
            or labels.get("app")
            or labels.get("job")
            or infer_workload_name(labels.get("pod"))
            or "unknown"
        ).strip().lower()
        service = str(
            labels.get("service")
            or labels.get("app")
            or labels.get("workload")
            or workload
        ).strip().lower()
        cluster_name = str(labels.get("cluster") or cluster or settings.CLUSTER_NAME).strip().lower()
        severity = normalize_severity(labels.get("severity") or "WARNING")

        starts_at = alert.get("activeAt") or alert.get("startsAt")
        timestamp = normalize_utc_timestamp(starts_at)

        description = sanitize_text(
            annotations.get("summary")
            or annotations.get("description")
            or f"Prometheus alert '{alert_name}' firing on {namespace}/{workload}"
        )

        # Path-independent canonical identity so Prometheus /api/v1/alerts and Alertmanager
        # webhooks produce the exact same signal_id for the same logical alert.
        fingerprint = alert.get("fingerprint")
        identity_key = canonical_alert_identity(alert_name, labels)

        signal_id = deterministic_signal_id(
            source="prometheus",
            signal_type=f"alert.{alert_name}",
            cluster=cluster_name,
            namespace=namespace,
            workload=workload,
            identity_key=identity_key,
        )

        evidence_ref: Dict[str, Any] = {
            "source": "prometheus",
            "ref_type": "alert",
            "ingestion_path": ingestion_path,
            "alert_name": alert_name,
            "query_or_path": "/api/v1/alerts",
            "external_id": str(fingerprint) if fingerprint else identity_key[:64],
            "timestamp": timestamp,
        }
        if alert.get("value") is not None:
            evidence_ref["value"] = alert.get("value")
        if fingerprint:
            evidence_ref["alertmanager_fingerprint"] = str(fingerprint)

        metadata: Dict[str, Any] = {
            "alert_name": alert_name,
            "state": alert.get("state", "firing"),
            "ingestion_path": ingestion_path,
            "canonical_identity": identity_key,
            "annotations": sanitize_dict(annotations),
        }
        if fingerprint:
            metadata["alertmanager_fingerprint"] = str(fingerprint)

        return IncidentSignal(
            signal_id=signal_id,
            source="prometheus",
            signal_type=f"alert.{alert_name}",
            severity=severity,
            service=service,
            namespace=namespace,
            workload=workload,
            cluster=cluster_name,
            timestamp=timestamp,
            description=description,
            evidence_reference=evidence_ref,
            labels={str(k): str(v) for k, v in sanitize_dict(labels).items()},
            metadata=metadata,
        )

    @staticmethod
    def from_alertmanager_item(
        status: str,
        labels: Dict[str, Any],
        annotations: Dict[str, Any],
        starts_at: Optional[str] = None,
        fingerprint: Optional[str] = None,
        generator_url: Optional[str] = None,
        cluster: Optional[str] = None,
    ) -> Optional[IncidentSignal]:
        if str(status).lower() != "firing":
            return None
        payload: Dict[str, Any] = {
            "state": "firing",
            "labels": labels or {},
            "annotations": annotations or {},
            "startsAt": starts_at,
            "fingerprint": fingerprint,
        }
        sig = SignalNormalizer.from_prometheus_alert(
            payload,
            cluster=cluster,
            ingestion_path="alertmanager_webhook",
        )
        if sig and generator_url:
            meta = dict(sig.metadata)
            meta["generator_url"] = sanitize_text(generator_url, max_length=512)
            ev = dict(sig.evidence_reference)
            ev["generator_url"] = sanitize_text(generator_url, max_length=512)
            return sig.model_copy(update={"metadata": meta, "evidence_reference": ev})
        return sig

    @staticmethod
    def from_loki_logs(
        logs: List[Dict[str, Any]],
        logql: str,
        namespace: str,
        workload: Optional[str] = None,
        cluster: Optional[str] = None,
    ) -> List[IncidentSignal]:
        """
        Normalize raw Loki log entries into deduplicated error-pattern signals.
        Avoids generating duplicate signals from repeated identical log lines while
        preserving sample count, request IDs, and the originating LogQL query reference.
        """
        if not logs:
            return []

        cluster_name = (cluster or settings.CLUSTER_NAME).strip().lower()
        grouped: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

        for entry in logs:
            if not isinstance(entry, dict):
                continue
            labels = entry.get("labels") or {}
            if not isinstance(labels, dict):
                labels = {}
            msg = str(entry.get("message") or entry.get("raw") or "").strip()
            if not msg:
                continue

            entry_ns = str(labels.get("namespace") or namespace or "default").strip().lower()
            entry_wl = str(
                workload
                or labels.get("workload")
                or labels.get("app")
                or infer_workload_name(labels.get("pod"), "pod")
                or "unknown"
            ).strip().lower()
            entry_svc = str(labels.get("service") or labels.get("app") or entry_wl).strip().lower()
            error_type = entry.get("error_type")
            level = str(entry.get("level") or "ERROR").upper()
            pattern_fp = fingerprint_log_pattern(msg, error_type=error_type)
            ts = normalize_utc_timestamp(entry.get("timestamp_ns"))

            key = (entry_ns, entry_wl, pattern_fp)
            if key not in grouped:
                grouped[key] = {
                    "namespace": entry_ns,
                    "workload": entry_wl,
                    "service": entry_svc,
                    "pattern_fp": pattern_fp,
                    "error_type": str(error_type) if error_type else None,
                    "level": level,
                    "sample_message": sanitize_text(msg, max_length=512),
                    "first_ts": ts,
                    "last_ts": ts,
                    "count": 1,
                    "labels": dict(labels),
                    "request_ids": [entry["request_id"]] if entry.get("request_id") else [],
                }
            else:
                grp = grouped[key]
                grp["count"] += 1
                grp["first_ts"] = min(grp["first_ts"], ts)
                grp["last_ts"] = max(grp["last_ts"], ts)
                req_id = entry.get("request_id")
                if req_id and req_id not in grp["request_ids"] and len(grp["request_ids"]) < 10:
                    grp["request_ids"].append(str(req_id))

        signals: List[IncidentSignal] = []
        for grp in grouped.values():
            sig_type = f"log.{grp['error_type'].lower()}" if grp["error_type"] else f"log.{grp['level'].lower()}_pattern"
            # Bucket timestamp to 5-minute window so repeated runs on the same storm deduplicate cleanly
            bucket = grp["first_ts"][:15]  # YYYY-MM-DDTHH:M (10-min bucket)
            identity_key = f"{grp['pattern_fp']}:{bucket}"

            signal_id = deterministic_signal_id(
                source="loki",
                signal_type=sig_type,
                cluster=cluster_name,
                namespace=grp["namespace"],
                workload=grp["workload"],
                identity_key=identity_key,
            )

            severity = normalize_severity("CRITICAL" if grp["level"] in ("FATAL", "CRITICAL") else grp["level"])
            count = grp["count"]
            desc = (
                f"[{count} occurrence{'s' if count != 1 else ''}] {grp['sample_message']}"
                if count > 1
                else grp["sample_message"]
            )

            evidence_ref = {
                "source": "loki",
                "ref_type": "logql",
                "query_or_path": logql,
                "external_id": grp["pattern_fp"],
                "occurrence_count": count,
                "request_ids": grp["request_ids"],
                "first_timestamp": grp["first_ts"],
                "last_timestamp": grp["last_ts"],
            }

            signals.append(
                IncidentSignal(
                    signal_id=signal_id,
                    source="loki",
                    signal_type=sig_type,
                    severity=severity,
                    service=grp["service"],
                    namespace=grp["namespace"],
                    workload=grp["workload"],
                    cluster=cluster_name,
                    timestamp=grp["last_ts"],
                    description=desc,
                    evidence_reference=evidence_ref,
                    labels={str(k): str(v) for k, v in sanitize_dict(grp["labels"]).items()},
                    metadata={
                        "pattern_fingerprint": grp["pattern_fp"],
                        "occurrence_count": count,
                        "error_type": grp["error_type"],
                        "request_ids": grp["request_ids"],
                    },
                )
            )

        return signals

    @staticmethod
    def from_k8s_pod_summary(
        pod_summary: Dict[str, Any],
        namespace: str,
        cluster: Optional[str] = None,
        timestamp: Optional[str] = None,
    ) -> Optional[IncidentSignal]:
        """
        Convert an unhealthy Kubernetes pod summary into an IncidentSignal.
        Healthy, ready pods with zero restarts do not emit incident signals.
        """
        if not isinstance(pod_summary, dict):
            return None
        pod_name = str(pod_summary.get("pod_name") or "").strip()
        if not pod_name:
            return None

        phase = str(pod_summary.get("phase") or "Unknown")
        is_ready = bool(pod_summary.get("is_ready", False))
        restarts = int(pod_summary.get("restart_count") or 0)
        reason = str(pod_summary.get("current_state_reason") or "Unknown")
        last_term_reason = pod_summary.get("last_termination_reason")

        is_unhealthy = (
            not is_ready
            or phase in ("Failed", "Pending", "Unknown")
            or restarts >= 2
            or reason in ("CrashLoopBackOff", "ImagePullBackOff", "ErrImagePull", "OOMKilled", "Error", "CreateContainerConfigError")
        )
        if not is_unhealthy:
            return None

        cluster_name = (cluster or settings.CLUSTER_NAME).strip().lower()
        ns = str(pod_summary.get("namespace") or namespace or "default").strip().lower()
        workload = infer_workload_name(pod_name, "pod")
        service = workload

        if reason in ("CrashLoopBackOff", "OOMKilled") or last_term_reason == "OOMKilled" or restarts >= 5:
            severity = "CRITICAL"
        elif not is_ready or phase == "Failed" or reason in ("ImagePullBackOff", "ErrImagePull", "Error"):
            severity = "ERROR"
        else:
            severity = "WARNING"

        ts = normalize_utc_timestamp(timestamp)
        sig_type = f"k8s.pod.{reason.lower()}"
        identity_key = f"{pod_name}:{reason}:restarts={restarts}:ready={is_ready}"
        signal_id = deterministic_signal_id(
            source="kubernetes",
            signal_type=sig_type,
            cluster=cluster_name,
            namespace=ns,
            workload=workload,
            identity_key=identity_key,
        )

        desc = (
            f"Pod {pod_name} phase={phase} ready={is_ready} "
            f"reason={reason} restarts={restarts}"
        )
        if last_term_reason:
            desc += f" last_termination={last_term_reason}"

        return IncidentSignal(
            signal_id=signal_id,
            source="kubernetes",
            signal_type=sig_type,
            severity=severity,
            service=service,
            namespace=ns,
            workload=workload,
            cluster=cluster_name,
            timestamp=ts,
            description=desc,
            evidence_reference={
                "source": "kubernetes",
                "ref_type": "pod_status",
                "query_or_path": f"pods/{ns}/{pod_name}",
                "external_id": pod_name,
                "timestamp": ts,
            },
            labels={
                "pod": pod_name,
                "namespace": ns,
                "workload": workload,
                "node": str(pod_summary.get("node_name") or "unknown"),
            },
            metadata={
                "phase": phase,
                "is_ready": is_ready,
                "restart_count": restarts,
                "current_state_reason": reason,
                "last_termination_reason": last_term_reason,
                "last_exit_code": pod_summary.get("last_exit_code"),
                "node_name": pod_summary.get("node_name"),
            },
        )

    @staticmethod
    def from_k8s_event(
        event: Dict[str, Any],
        namespace: str,
        cluster: Optional[str] = None,
    ) -> Optional[IncidentSignal]:
        """Convert a Warning or failure-related Kubernetes event into an IncidentSignal."""
        if not isinstance(event, dict):
            return None
        ev_type = str(event.get("type") or "Normal")
        reason = str(event.get("reason") or "").strip()
        if ev_type != "Warning" and reason not in _INTERESTING_K8S_REASONS:
            return None

        obj_name = str(event.get("object_name") or "").strip()
        obj_kind = str(event.get("object_kind") or "Pod")
        ns = str(event.get("namespace") or namespace or "default").strip().lower()
        cluster_name = (cluster or settings.CLUSTER_NAME).strip().lower()
        workload = infer_workload_name(obj_name, obj_kind)
        ts = normalize_utc_timestamp(event.get("last_timestamp") or event.get("first_timestamp"))

        if reason in ("OOMKilled", "CrashLoopBackOff", "NodeNotReady"):
            severity = "CRITICAL"
        elif reason in ("BackOff", "Failed", "FailedScheduling", "ImagePullBackOff", "ErrImagePull", "Evicted", "FailedMount"):
            severity = "ERROR"
        else:
            severity = "WARNING"

        sig_type = f"k8s.event.{reason.lower() or 'warning'}"
        identity_key = f"{obj_kind}:{obj_name}:{reason}:{ts[:16]}"
        signal_id = deterministic_signal_id(
            source="kubernetes",
            signal_type=sig_type,
            cluster=cluster_name,
            namespace=ns,
            workload=workload,
            identity_key=identity_key,
        )

        msg = sanitize_text(event.get("message") or f"{reason} on {obj_kind}/{obj_name}")
        count = int(event.get("count") or 1)
        return IncidentSignal(
            signal_id=signal_id,
            source="kubernetes",
            signal_type=sig_type,
            severity=severity,
            service=workload,
            namespace=ns,
            workload=workload,
            cluster=cluster_name,
            timestamp=ts,
            description=f"[{reason}] {msg}" + (f" (count={count})" if count > 1 else ""),
            evidence_reference={
                "source": "kubernetes",
                "ref_type": "k8s_event",
                "query_or_path": f"events/{ns}/{obj_kind}/{obj_name}",
                "external_id": str(event.get("object_uid") or f"{obj_kind}/{obj_name}"),
                "timestamp": ts,
            },
            labels={
                "namespace": ns,
                "workload": workload,
                "object_kind": obj_kind,
                "object_name": obj_name,
                "reason": reason,
            },
            metadata={
                "event_type": ev_type,
                "reason": reason,
                "count": count,
                "first_timestamp": event.get("first_timestamp"),
                "last_timestamp": event.get("last_timestamp"),
            },
        )

    @staticmethod
    def from_k8s_deployment_rollout(
        rollout: Dict[str, Any],
        cluster: Optional[str] = None,
    ) -> Optional[DeploymentEvent]:
        if not isinstance(rollout, dict):
            return None
        dep_name = str(rollout.get("deployment_name") or "").strip().lower()
        ns = str(rollout.get("namespace") or "default").strip().lower()
        if not dep_name:
            return None
        dep_id = str(rollout.get("deployment_id") or f"{ns}/{dep_name}")
        revision = str(rollout.get("revision") or "unknown")
        ts = normalize_utc_timestamp(rollout.get("timestamp"))
        cluster_name = (cluster or settings.CLUSTER_NAME).strip().lower()

        digest = hashlib.sha256(f"{cluster_name}|{dep_id}|{revision}|{ts}".encode("utf-8")).hexdigest()[:12]
        return DeploymentEvent(
            deployment_event_id=f"dep-{digest}",
            deployment_id=dep_id,
            cluster=cluster_name,
            namespace=ns,
            workload=dep_name,
            service=str(rollout.get("service") or dep_name).strip().lower(),
            deployment_timestamp=ts,
            version_or_revision=revision,
            image=rollout.get("image"),
            source="kubernetes",
            metadata={
                "uid": rollout.get("uid"),
                "labels": sanitize_dict(rollout.get("labels")),
            },
        )


class SignalCollector:
    """
    Collects real telemetry signals and deployment rollouts from existing
    read-only Prometheus, Loki, and Kubernetes clients.
    Reports partial integration failures transparently without fabricating data.
    """

    def __init__(
        self,
        prom_client: Optional[PrometheusClient] = None,
        loki_client: Optional[LokiClient] = None,
        k8s_client: Optional[KubernetesInvestigationClient] = None,
        cluster_name: Optional[str] = None,
    ):
        self.prom_client = prom_client or PrometheusClient()
        self.loki_client = loki_client or LokiClient()
        self.k8s_client = k8s_client or KubernetesInvestigationClient()
        self.cluster_name = (cluster_name or settings.CLUSTER_NAME).strip().lower()

    def collect_all(
        self,
        namespaces: Optional[List[str]] = None,
        lookback_seconds: Optional[int] = None,
    ) -> Tuple[List[IncidentSignal], List[DeploymentEvent], List[SourceCollectionStatus]]:
        lookback = lookback_seconds or settings.CORRELATION_LOOKBACK_SECONDS
        target_namespaces = [n.strip().lower() for n in (namespaces or [settings.DEFAULT_NAMESPACE]) if n and n.strip()]

        signals: List[IncidentSignal] = []
        deployments: List[DeploymentEvent] = []
        statuses: List[SourceCollectionStatus] = []

        # 1. Prometheus firing alerts
        prom_sigs, prom_status = self._collect_prometheus()
        signals.extend(prom_sigs)
        statuses.append(prom_status)

        # 2. Loki error/fatal patterns
        loki_sigs, loki_status = self._collect_loki(target_namespaces, lookback)
        signals.extend(loki_sigs)
        statuses.append(loki_status)

        # 3. Kubernetes pod health, warning events, and deployment rollouts
        k8s_sigs, k8s_deps, k8s_status = self._collect_kubernetes(target_namespaces, lookback)
        signals.extend(k8s_sigs)
        deployments.extend(k8s_deps)
        statuses.append(k8s_status)

        return signals, deployments, statuses

    def _collect_prometheus(self) -> Tuple[List[IncidentSignal], SourceCollectionStatus]:
        t0 = time.monotonic()
        try:
            alerts = self.prom_client.get_firing_alerts()
            signals: List[IncidentSignal] = []
            for alert in alerts:
                sig = SignalNormalizer.from_prometheus_alert(alert, cluster=self.cluster_name)
                if sig:
                    signals.append(sig)
            return signals, SourceCollectionStatus(
                source="prometheus",
                available=True,
                signals_collected=len(signals),
                duration_ms=round((time.monotonic() - t0) * 1000, 2),
            )
        except Exception as e:
            logger.warning(f"Prometheus signal collection failed: {e}")
            return [], SourceCollectionStatus(
                source="prometheus",
                available=False,
                signals_collected=0,
                error=sanitize_text(str(e), max_length=256),
                duration_ms=round((time.monotonic() - t0) * 1000, 2),
            )

    def _collect_loki(
        self,
        namespaces: List[str],
        lookback_seconds: int,
    ) -> Tuple[List[IncidentSignal], SourceCollectionStatus]:
        t0 = time.monotonic()
        try:
            if not self.loki_client.is_available():
                return [], SourceCollectionStatus(
                    source="loki",
                    available=False,
                    signals_collected=0,
                    error="Loki /ready check failed or endpoint unreachable",
                    duration_ms=round((time.monotonic() - t0) * 1000, 2),
                )

            signals: List[IncidentSignal] = []
            errors: List[str] = []
            for ns in namespaces:
                logql = f'{{namespace="{ns}"}} |~ "(?i)(ERROR|CRITICAL|FATAL|Exception|OOMKilled)"'
                try:
                    raw_logs = self.loki_client.query_range(
                        logql=logql,
                        limit=settings.LOGS_LIMIT,
                        lookback_seconds=lookback_seconds,
                    )
                    signals.extend(
                        SignalNormalizer.from_loki_logs(
                            raw_logs,
                            logql=logql,
                            namespace=ns,
                            cluster=self.cluster_name,
                        )
                    )
                except Exception as ns_err:
                    errors.append(f"{ns}: {ns_err}")

            return signals, SourceCollectionStatus(
                source="loki",
                available=len(errors) < len(namespaces) if namespaces else True,
                signals_collected=len(signals),
                error=sanitize_text("; ".join(errors), max_length=256) if errors else None,
                duration_ms=round((time.monotonic() - t0) * 1000, 2),
            )
        except Exception as e:
            logger.warning(f"Loki signal collection failed: {e}")
            return [], SourceCollectionStatus(
                source="loki",
                available=False,
                signals_collected=0,
                error=sanitize_text(str(e), max_length=256),
                duration_ms=round((time.monotonic() - t0) * 1000, 2),
            )

    def _collect_kubernetes(
        self,
        namespaces: List[str],
        lookback_seconds: int,
    ) -> Tuple[List[IncidentSignal], List[DeploymentEvent], SourceCollectionStatus]:
        t0 = time.monotonic()
        try:
            if not self.k8s_client.is_available():
                return [], [], SourceCollectionStatus(
                    source="kubernetes",
                    available=False,
                    signals_collected=0,
                    error="kubectl client unavailable",
                    duration_ms=round((time.monotonic() - t0) * 1000, 2),
                )

            signals: List[IncidentSignal] = []
            deployments: List[DeploymentEvent] = []
            errors: List[str] = []

            for ns in namespaces:
                # Pod health summaries
                try:
                    pod_summaries = self.k8s_client.get_pod_health_summaries(namespace=ns)
                    for pod in pod_summaries:
                        sig = SignalNormalizer.from_k8s_pod_summary(pod, namespace=ns, cluster=self.cluster_name)
                        if sig:
                            signals.append(sig)
                except Exception as e:
                    errors.append(f"pods({ns}): {e}")

                # Warning & failure events
                try:
                    events = self.k8s_client.get_warning_events(
                        namespace=ns,
                        limit=settings.EVENTS_LIMIT,
                        lookback_seconds=lookback_seconds,
                    )
                    for ev in events:
                        sig = SignalNormalizer.from_k8s_event(ev, namespace=ns, cluster=self.cluster_name)
                        if sig:
                            signals.append(sig)
                except Exception as e:
                    errors.append(f"events({ns}): {e}")

                # Read-only deployment rollouts
                try:
                    rollouts = self.k8s_client.get_deployment_rollouts(namespace=ns)
                    for r in rollouts:
                        dep_ev = SignalNormalizer.from_k8s_deployment_rollout(r, cluster=self.cluster_name)
                        if dep_ev:
                            deployments.append(dep_ev)
                except Exception as e:
                    errors.append(f"deployments({ns}): {e}")

            all_failed = len(errors) >= (len(namespaces) * 3) if namespaces else False
            return signals, deployments, SourceCollectionStatus(
                source="kubernetes",
                available=not all_failed,
                signals_collected=len(signals),
                error=sanitize_text("; ".join(errors), max_length=256) if errors else None,
                duration_ms=round((time.monotonic() - t0) * 1000, 2),
            )
        except Exception as e:
            logger.warning(f"Kubernetes signal collection failed: {e}")
            return [], [], SourceCollectionStatus(
                source="kubernetes",
                available=False,
                signals_collected=0,
                error=sanitize_text(str(e), max_length=256),
                duration_ms=round((time.monotonic() - t0) * 1000, 2),
            )

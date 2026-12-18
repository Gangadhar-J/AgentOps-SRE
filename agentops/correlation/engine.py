from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

from agentops.config import settings
from agentops.correlation.models import (
    DeploymentAssociation,
    DeploymentEvent,
    IncidentCluster,
    IncidentSignal,
    TemporalRelationship,
    deterministic_incident_id,
    max_severity,
    parse_utc_datetime,
)

_UNKNOWN_VALUES = {"", "unknown", "none", "n/a", "null"}


def _is_concrete(value: Optional[str]) -> bool:
    return bool(value and value.strip().lower() not in _UNKNOWN_VALUES)


@dataclass(frozen=True)
class CorrelationMatch:
    matched: bool
    rule: str
    reason: str


class _UnionFind:
    def __init__(self, n: int):
        self.parent = list(range(n))

    def find(self, i: int) -> int:
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, i: int, j: int) -> bool:
        ri, rj = self.find(i), self.find(j)
        if ri == rj:
            return False
        if ri < rj:
            self.parent[rj] = ri
        else:
            self.parent[ri] = rj
        return True


class CorrelationEngine:
    """
    Deterministic, explainable rule-based Incident Correlation Engine.

    Groups related IncidentSignals strictly by:
      1. Same cluster AND within configurable time window (mandatory gate)
      2. Same namespace and workload
      3. Same service (within same cluster)
      4. Explicit configured infrastructure/service dependency edges (if provided)

    Unrelated services occurring simultaneously are NEVER grouped together.
    """

    def __init__(
        self,
        window_seconds: Optional[int] = None,
        deployment_window_seconds: Optional[int] = None,
        dependencies: Optional[Dict[str, List[str]]] = None,
    ):
        self.window_seconds = int(
            window_seconds if window_seconds is not None else settings.CORRELATION_WINDOW_SECONDS
        )
        self.deployment_window_seconds = int(
            deployment_window_seconds
            if deployment_window_seconds is not None
            else settings.DEPLOYMENT_CORRELATION_WINDOW_SECONDS
        )
        # Normalize dependency map into symmetric lookup of lowercased service pairs
        self._dependency_edges: Set[Tuple[str, str]] = set()
        if dependencies:
            for src, targets in dependencies.items():
                s_norm = src.strip().lower()
                for tgt in targets:
                    t_norm = tgt.strip().lower()
                    if s_norm and t_norm and s_norm != t_norm:
                        pair = (min(s_norm, t_norm), max(s_norm, t_norm))
                        self._dependency_edges.add(pair)

    def evaluate_pair(self, a: IncidentSignal, b: IncidentSignal) -> CorrelationMatch:
        """
        Deterministically decide whether two signals should be correlated.
        Always returns a human-readable explanation when matched.
        """
        # Mandatory Gate 1: Same cluster
        if a.cluster != b.cluster:
            return CorrelationMatch(False, "cluster_mismatch", "Signals originate from different clusters.")

        # Mandatory Gate 2: Within configurable time window
        ta = parse_utc_datetime(a.timestamp)
        tb = parse_utc_datetime(b.timestamp)
        delta_s = abs((tb - ta).total_seconds())
        if delta_s > self.window_seconds:
            return CorrelationMatch(
                False,
                "outside_time_window",
                f"Signals are {delta_s:.0f}s apart, exceeding configured window ({self.window_seconds}s).",
            )

        # Rule 1: Same namespace and workload
        if (
            _is_concrete(a.namespace)
            and a.namespace == b.namespace
            and _is_concrete(a.workload)
            and a.workload == b.workload
        ):
            return CorrelationMatch(
                True,
                "same_namespace_workload",
                (
                    f"Same cluster='{a.cluster}', namespace='{a.namespace}', "
                    f"workload='{a.workload}' within {self.window_seconds}s window (delta={delta_s:.0f}s)."
                ),
            )

        # Rule 2: Same service (concrete service identifier inside same cluster)
        if _is_concrete(a.service) and a.service == b.service:
            return CorrelationMatch(
                True,
                "same_service",
                (
                    f"Same cluster='{a.cluster}', service='{a.service}' "
                    f"within {self.window_seconds}s window (delta={delta_s:.0f}s)."
                ),
            )

        # Rule 3: Explicit topology/infrastructure dependency edge
        if _is_concrete(a.service) and _is_concrete(b.service):
            pair = (min(a.service, b.service), max(a.service, b.service))
            if pair in self._dependency_edges:
                return CorrelationMatch(
                    True,
                    "service_dependency",
                    (
                        f"Configured dependency edge between '{a.service}' and '{b.service}' "
                        f"in cluster='{a.cluster}' within {self.window_seconds}s window (delta={delta_s:.0f}s)."
                    ),
                )

        # Default Deny: Never group unrelated services merely due to timestamp proximity
        return CorrelationMatch(
            False,
            "unrelated_scope",
            "Signals have no matching workload, service, or configured dependency relationship.",
        )

    def correlate(
        self,
        signals: List[IncidentSignal],
        existing_clusters: Optional[List[IncidentCluster]] = None,
        deployments: Optional[List[DeploymentEvent]] = None,
    ) -> List[IncidentCluster]:
        """
        Deterministically group IncidentSignals into IncidentClusters.
        Preserves every original signal and reuses existing cluster IDs when
        incoming signals overlap or extend an active cluster within the time window.
        """
        if not signals:
            return []

        # Deduplicate input signals by signal_id and sort deterministically
        unique_map: Dict[str, IncidentSignal] = {}
        for sig in signals:
            unique_map[sig.signal_id] = sig
        ordered = sorted(unique_map.values(), key=lambda s: (parse_utc_datetime(s.timestamp), s.signal_id))

        n = len(ordered)
        uf = _UnionFind(n)
        group_reasons: Dict[int, List[str]] = {}

        # Pairwise comparison limited by sorted timestamps so we break early past window_seconds
        timestamps = [parse_utc_datetime(s.timestamp) for s in ordered]
        for i in range(n):
            for j in range(i + 1, n):
                if (timestamps[j] - timestamps[i]).total_seconds() > self.window_seconds:
                    break
                match = self.evaluate_pair(ordered[i], ordered[j])
                if match.matched:
                    merged = uf.union(i, j)
                    root = uf.find(i)
                    if merged:
                        group_reasons.setdefault(root, [])
                        if match.reason not in group_reasons[root]:
                            group_reasons[root].append(match.reason)
                    elif match.rule not in {r.split(":")[0] for r in group_reasons.get(root, [])}:
                        # Keep compact deduplicated explanation per distinct rule type
                        existing_r = group_reasons.setdefault(root, [])
                        if match.reason not in existing_r and len(existing_r) < 10:
                            existing_r.append(match.reason)

        # Gather connected components
        components: Dict[int, List[IncidentSignal]] = {}
        component_reasons: Dict[int, List[str]] = {}
        for idx, sig in enumerate(ordered):
            root = uf.find(idx)
            components.setdefault(root, []).append(sig)
            for reason in group_reasons.get(idx, []):
                rlist = component_reasons.setdefault(root, [])
                if reason not in rlist:
                    rlist.append(reason)

        now_iso = datetime.now(timezone.utc).isoformat()
        clusters: List[IncidentCluster] = []
        used_existing_ids: Set[str] = set()

        for root in sorted(components.keys()):
            group = components[root]
            reasons = component_reasons.get(root, [])
            if not reasons:
                s0 = group[0]
                reasons = [
                    f"Single ungrouped signal from source='{s0.source}' on "
                    f"{s0.namespace}/{s0.workload} (cluster='{s0.cluster}')."
                ]

            affected_services = sorted({s.service for s in group if _is_concrete(s.service)})
            if not affected_services:
                affected_services = sorted({s.service for s in group})
            affected_workloads = sorted({f"{s.namespace}/{s.workload}" for s in group})
            first_seen = group[0].timestamp
            last_seen = group[-1].timestamp
            severity = max_severity([s.severity for s in group])
            original_signal_ids = [s.signal_id for s in group]
            evidence_refs = [
                {
                    "signal_id": s.signal_id,
                    "source": s.source,
                    **s.evidence_reference,
                }
                for s in group
            ]
            sources = sorted({s.source for s in group})
            title = _build_cluster_title(group, affected_workloads, severity)

            incident_id = self._resolve_incident_id(
                group=group,
                affected_services=affected_services,
                affected_workloads=affected_workloads,
                first_seen=first_seen,
                last_seen=last_seen,
                existing_clusters=existing_clusters or [],
                used_ids=used_existing_ids,
            )
            used_existing_ids.add(incident_id)

            dep_assocs = (
                self.associate_deployments(
                    cluster_name=group[0].cluster,
                    affected_services=affected_services,
                    affected_workloads=affected_workloads,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    deployments=deployments,
                )
                if deployments
                else []
            )

            # Attach summary reason when deployment temporal correlation is present
            if dep_assocs:
                for assoc in dep_assocs:
                    dep_note = (
                        f"Temporally correlated with deployment '{assoc.deployment_id}' "
                        f"(rev={assoc.version_or_revision}, {assoc.temporal_relationship}, "
                        f"delta={assoc.delta_seconds:.0f}s; causation not confirmed)."
                    )
                    if dep_note not in reasons:
                        reasons.append(dep_note)

            if len(sources) > 1:
                src_note = f"Correlated across {len(sources)} telemetry sources: {', '.join(sources)}."
                if src_note not in reasons:
                    reasons.insert(0, src_note)

            clusters.append(
                IncidentCluster(
                    incident_id=incident_id,
                    title=title,
                    severity=severity,
                    status="OPEN",
                    affected_services=affected_services,
                    affected_workloads=affected_workloads,
                    first_seen=first_seen,
                    last_seen=last_seen,
                    signal_count=len(original_signal_ids),
                    original_signal_ids=original_signal_ids,
                    evidence_references=evidence_refs,
                    correlation_reasons=reasons,
                    deployment_associations=dep_assocs,
                    created_at=now_iso,
                    updated_at=now_iso,
                    signals=group,
                )
            )

        # Deterministic output order: highest severity first, then most recently seen
        clusters.sort(
            key=lambda c: (parse_utc_datetime(c.last_seen), c.incident_id),
            reverse=True,
        )
        return clusters

    def associate_deployments(
        self,
        cluster_name: str,
        affected_services: List[str],
        affected_workloads: List[str],
        first_seen: str,
        last_seen: str,
        deployments: List[DeploymentEvent],
    ) -> List[DeploymentAssociation]:
        """
        Temporally associate DeploymentEvents with an incident cluster.
        Explicitly distinguishes temporal proximity from confirmed causation.
        """
        if not deployments:
            return []

        first_dt = parse_utc_datetime(first_seen)
        last_dt = parse_utc_datetime(last_seen)
        wl_set = set(affected_workloads)
        svc_set = set(affected_services)
        associations: List[DeploymentAssociation] = []

        for dep in deployments:
            if dep.cluster != cluster_name:
                continue
            dep_wl_key = f"{dep.namespace}/{dep.workload}"
            dep_svc = (dep.service or dep.workload).lower()
            if dep_wl_key not in wl_set and dep_svc not in svc_set:
                continue

            dep_dt = parse_utc_datetime(dep.deployment_timestamp)
            # Positive delta => deployment happened BEFORE incident first_seen
            delta_s = (first_dt - dep_dt).total_seconds()

            relationship: Optional[TemporalRelationship] = None
            if 0 <= delta_s <= self.deployment_window_seconds:
                relationship = "PRECEDED_INCIDENT"
                explanation = (
                    f"Deployment '{dep.deployment_id}' (rev={dep.version_or_revision}) occurred "
                    f"{delta_s:.0f}s before incident first_seen. Temporal correlation only; "
                    "causation is NOT confirmed."
                )
            elif dep_dt >= first_dt and dep_dt <= last_dt:
                relationship = "CONCURRENT_WITH_INCIDENT"
                explanation = (
                    f"Deployment '{dep.deployment_id}' (rev={dep.version_or_revision}) occurred "
                    f"during the incident window ({abs(delta_s):.0f}s after first_seen). "
                    "Temporal correlation only; causation is NOT confirmed."
                )
            elif 0 < (dep_dt - last_dt).total_seconds() <= self.deployment_window_seconds:
                # Deployment happened shortly after incident (e.g. rollback/fix attempt)
                relationship = "FOLLOWED_INCIDENT"
                after_s = (dep_dt - last_dt).total_seconds()
                explanation = (
                    f"Deployment '{dep.deployment_id}' (rev={dep.version_or_revision}) occurred "
                    f"{after_s:.0f}s after incident last_seen (possible mitigation or unrelated change). "
                    "Temporal correlation only; causation is NOT confirmed."
                )

            if relationship is None:
                continue

            associations.append(
                DeploymentAssociation(
                    deployment_event_id=dep.deployment_event_id,
                    deployment_id=dep.deployment_id,
                    workload=dep.workload,
                    namespace=dep.namespace,
                    deployment_timestamp=dep.deployment_timestamp,
                    version_or_revision=dep.version_or_revision,
                    image=dep.image,
                    temporal_relationship=relationship,
                    delta_seconds=round(delta_s, 1),
                    causation_confirmed=False,
                    explanation=explanation,
                )
            )

        associations.sort(key=lambda a: abs(a.delta_seconds))
        return associations

    def _resolve_incident_id(
        self,
        group: List[IncidentSignal],
        affected_services: List[str],
        affected_workloads: List[str],
        first_seen: str,
        last_seen: str,
        existing_clusters: List[IncidentCluster],
        used_ids: Set[str],
    ) -> str:
        """
        Reuse an existing cluster ID if signals overlap OR share the same
        (cluster, workloads/services) inside the correlation time window.
        Otherwise compute a deterministic ID from canonical scope + time bucket.
        """
        group_sig_ids = {s.signal_id for s in group}
        group_first = parse_utc_datetime(first_seen)
        group_last = parse_utc_datetime(last_seen)
        wl_set = set(affected_workloads)
        svc_set = set(affected_services)

        # 1. Exact signal overlap takes highest priority
        for existing in existing_clusters:
            if existing.incident_id in used_ids:
                continue
            if group_sig_ids & set(existing.original_signal_ids):
                return existing.incident_id

        # 2. Scope + time window overlap with non-resolved existing cluster
        for existing in existing_clusters:
            if existing.incident_id in used_ids or existing.status == "RESOLVED":
                continue
            ex_wl = set(existing.affected_workloads)
            ex_svc = set(existing.affected_services)
            shares_scope = bool(
                (wl_set & ex_wl and any(_is_concrete(w.split("/")[-1]) for w in (wl_set & ex_wl)))
                or (svc_set & ex_svc and any(_is_concrete(s) for s in (svc_set & ex_svc)))
            )
            if not shares_scope:
                continue
            ex_first = parse_utc_datetime(existing.first_seen)
            ex_last = parse_utc_datetime(existing.last_seen)
            # Check interval distance <= window_seconds
            gap = max(
                0.0,
                (group_first - ex_last).total_seconds(),
                (ex_first - group_last).total_seconds(),
            )
            if gap <= self.window_seconds:
                return existing.incident_id

        # 3. Deterministic ID for new cluster
        cluster_name = group[0].cluster
        scope_key = "|".join(sorted(wl_set)) if wl_set else "|".join(sorted(svc_set))
        if not any(_is_concrete(w.split("/")[-1]) for w in wl_set) and not any(_is_concrete(s) for s in svc_set):
            return deterministic_incident_id(f"{cluster_name}|singleton|{group[0].signal_id}")
        window_bucket = int(group_first.timestamp() // max(1, self.window_seconds))
        return deterministic_incident_id(f"{cluster_name}|{scope_key}|{window_bucket}")


def _build_cluster_title(
    group: List[IncidentSignal],
    affected_workloads: List[str],
    severity: str,
) -> str:
    primary_wl = affected_workloads[0] if affected_workloads else "unknown"
    extra = f" (+{len(affected_workloads) - 1} related)" if len(affected_workloads) > 1 else ""
    signal_types = [s.signal_type for s in group]
    # Highlight most prominent signal type
    lead_type = signal_types[0]
    for s in group:
        if s.severity == severity:
            lead_type = s.signal_type
            break
    clean_type = lead_type.replace("alert.", "").replace("k8s.pod.", "").replace("k8s.event.", "").replace("log.", "")
    return f"[{severity}] {primary_wl}{extra}: {clean_type} ({len(group)} signal{'s' if len(group) != 1 else ''})"

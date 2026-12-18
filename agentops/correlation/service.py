from datetime import datetime, timedelta, timezone
import logging
import time
from typing import Any, Dict, List, Optional
import uuid

from agentops.config import settings
from agentops.correlation.collectors import SignalCollector, SignalNormalizer
from agentops.correlation.engine import CorrelationEngine
from agentops.correlation.models import (
    CorrelationRunSummary,
    DeploymentEvent,
    IncidentCluster,
    IncidentSignal,
    SourceCollectionStatus,
)
from agentops.correlation.store import CorrelationStore

logger = logging.getLogger("agentops.correlation.service")


class CorrelationService:
    """
    Coordinates signal collection, idempotent persistence, deterministic correlation,
    deployment-event temporal association, and structured correlation event emission.
    """

    def __init__(
        self,
        store: Optional[CorrelationStore] = None,
        collector: Optional[SignalCollector] = None,
        engine: Optional[CorrelationEngine] = None,
        window_seconds: Optional[int] = None,
        deployment_window_seconds: Optional[int] = None,
        dependencies: Optional[Dict[str, List[str]]] = None,
    ):
        self.store = store or CorrelationStore()
        self.collector = collector or SignalCollector()
        self.engine = engine or CorrelationEngine(
            window_seconds=window_seconds,
            deployment_window_seconds=deployment_window_seconds,
            dependencies=dependencies,
        )

    def run_correlation(
        self,
        namespaces: Optional[List[str]] = None,
        lookback_seconds: Optional[int] = None,
        window_seconds: Optional[int] = None,
        collect_live: bool = True,
        extra_signals: Optional[List[IncidentSignal]] = None,
        extra_deployments: Optional[List[DeploymentEvent]] = None,
    ) -> CorrelationRunSummary:
        """
        Execute one deterministic correlation pass:
          1. Optionally collect real signals & deployments from Prometheus, Loki, Kubernetes.
          2. Persist signals & deployments idempotently in SQLite.
          3. Correlate all signals within lookback window against existing clusters.
          4. Persist/update clusters transactionally and emit SSE events.
        """
        t0 = time.monotonic()
        run_id = f"corr-{uuid.uuid4().hex[:8]}"
        lookback = int(lookback_seconds or settings.CORRELATION_LOOKBACK_SECONDS)
        engine = (
            self.engine
            if window_seconds is None
            else CorrelationEngine(
                window_seconds=window_seconds,
                deployment_window_seconds=self.engine.deployment_window_seconds,
            )
        )

        self.store.add_event(
            event_type="correlation_started",
            message=f"Correlation run '{run_id}' started (window={engine.window_seconds}s, lookback={lookback}s)",
            payload={"run_id": run_id, "window_seconds": engine.window_seconds, "lookback_seconds": lookback},
        )

        collected_signals: List[IncidentSignal] = list(extra_signals or [])
        collected_deployments: List[DeploymentEvent] = list(extra_deployments or [])
        source_statuses: List[SourceCollectionStatus] = []

        if collect_live:
            live_sigs, live_deps, source_statuses = self.collector.collect_all(
                namespaces=namespaces,
                lookback_seconds=lookback,
            )
            collected_signals.extend(live_sigs)
            collected_deployments.extend(live_deps)

        # Persist incoming signals & deployments idempotently
        inserted_sigs, dedup_sigs = self.store.upsert_signals(collected_signals)
        inserted_deps = self.store.upsert_deployment_events(collected_deployments)

        # Query bounded lookback window from SQLite so correlation spans all persisted sources
        since_iso = (datetime.now(timezone.utc) - timedelta(seconds=lookback)).isoformat()
        window_signals = self.store.list_signals(
            since_timestamp=since_iso,
            limit=settings.CORRELATION_MAX_SIGNALS,
        )
        dep_since_iso = (
            datetime.now(timezone.utc)
            - timedelta(seconds=lookback + engine.deployment_window_seconds)
        ).isoformat()
        window_deployments = self.store.list_deployment_events(
            since_timestamp=dep_since_iso,
            limit=200,
        )
        existing_clusters = self.store.list_clusters(limit=200)

        clusters = engine.correlate(
            signals=window_signals,
            existing_clusters=existing_clusters,
            deployments=window_deployments,
        )

        created_count = 0
        updated_count = 0
        incident_ids: List[str] = []

        for cluster in clusters:
            persisted, is_new, changed = self.store.upsert_cluster(cluster)
            incident_ids.append(persisted.incident_id)
            if is_new:
                created_count += 1
                self.store.add_event(
                    event_type="cluster_created",
                    incident_id=persisted.incident_id,
                    message=f"Created cluster {persisted.incident_id}: {persisted.title}",
                    payload={
                        "incident_id": persisted.incident_id,
                        "severity": persisted.severity,
                        "signal_count": persisted.signal_count,
                    },
                )
            elif changed:
                updated_count += 1
                self.store.add_event(
                    event_type="cluster_updated",
                    incident_id=persisted.incident_id,
                    message=f"Updated cluster {persisted.incident_id}: {persisted.signal_count} signals",
                    payload={
                        "incident_id": persisted.incident_id,
                        "severity": persisted.severity,
                        "signal_count": persisted.signal_count,
                    },
                )

        duration_ms = round((time.monotonic() - t0) * 1000, 2)
        summary = CorrelationRunSummary(
            run_id=run_id,
            window_seconds=engine.window_seconds,
            lookback_seconds=lookback,
            signals_collected=len(collected_signals),
            signals_persisted=inserted_sigs,
            signals_deduplicated=dedup_sigs,
            deployments_collected=inserted_deps,
            clusters_created=created_count,
            clusters_updated=updated_count,
            clusters_total=len(clusters),
            source_status=source_statuses,
            incident_ids=incident_ids,
            duration_ms=duration_ms,
        )

        self.store.add_event(
            event_type="correlation_completed",
            message=(
                f"Correlation run '{run_id}' completed in {duration_ms:.0f}ms: "
                f"{len(clusters)} cluster(s), {inserted_sigs} new signal(s)"
            ),
            payload=summary.model_dump(),
        )
        return summary

    def ingest_alert_signal(
        self,
        status: str,
        labels: Dict[str, Any],
        annotations: Dict[str, Any],
        starts_at: Optional[str] = None,
        fingerprint: Optional[str] = None,
        generator_url: Optional[str] = None,
    ) -> Optional[IncidentCluster]:
        """
        Safely normalize, persist, and incrementally correlate a single firing
        Alertmanager webhook alert without running external telemetry scrapes.
        """
        sig = SignalNormalizer.from_alertmanager_item(
            status=status,
            labels=labels,
            annotations=annotations,
            starts_at=starts_at,
            fingerprint=fingerprint,
            generator_url=generator_url,
        )
        if not sig:
            return None

        self.store.upsert_signals([sig])
        since_iso = (
            datetime.now(timezone.utc) - timedelta(seconds=self.engine.window_seconds * 2)
        ).isoformat()
        recent_signals = self.store.list_signals(
            since_timestamp=since_iso,
            namespace=sig.namespace,
            limit=settings.CORRELATION_MAX_SIGNALS,
        )
        existing = self.store.list_clusters(namespace=sig.namespace, limit=100)
        recent_deps = self.store.list_deployment_events(
            namespace=sig.namespace,
            limit=50,
        )
        clusters = self.engine.correlate(
            signals=recent_signals,
            existing_clusters=existing,
            deployments=recent_deps,
        )

        matched_cluster: Optional[IncidentCluster] = None
        for cluster in clusters:
            persisted, is_new, changed = self.store.upsert_cluster(cluster)
            if sig.signal_id in persisted.original_signal_ids:
                matched_cluster = persisted
                if is_new or changed:
                    self.store.add_event(
                        event_type="cluster_created" if is_new else "cluster_updated",
                        incident_id=persisted.incident_id,
                        message=f"Alert signal '{sig.signal_type}' correlated into {persisted.incident_id}",
                        payload={
                            "incident_id": persisted.incident_id,
                            "signal_id": sig.signal_id,
                            "signal_count": persisted.signal_count,
                        },
                    )
        return matched_cluster

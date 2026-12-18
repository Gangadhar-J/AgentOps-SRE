from datetime import datetime, timezone
import json
import logging
import os
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from agentops.config import settings
from agentops.correlation.models import (
    CorrelationEvent,
    DeploymentAssociation,
    DeploymentEvent,
    IncidentCluster,
    IncidentSignal,
    max_severity,
)

logger = logging.getLogger("agentops.correlation.store")


class CorrelationStore:
    """
    Durable, thread-safe SQLite-backed store for normalized IncidentSignals,
    deterministic IncidentClusters, DeploymentEvents, their relationships,
    and ordered correlation SSE events.

    Reuses the existing AgentOps SQLite database path and WAL/busy_timeout conventions.
    """

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or settings.DB_PATH
        db_dir = os.path.dirname(self.db_path)
        if db_dir:
            os.makedirs(db_dir, exist_ok=True)
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        with self._get_connection() as conn:
            cursor = conn.cursor()

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incident_signals (
                    signal_id TEXT PRIMARY KEY,
                    source TEXT NOT NULL,
                    signal_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    service TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    workload TEXT NOT NULL,
                    cluster TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    evidence_reference_json TEXT NOT NULL DEFAULT '{}',
                    labels_json TEXT NOT NULL DEFAULT '{}',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    ingested_at TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incident_clusters (
                    incident_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    status TEXT NOT NULL,
                    affected_services_json TEXT NOT NULL DEFAULT '[]',
                    affected_workloads_json TEXT NOT NULL DEFAULT '[]',
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    signal_count INTEGER NOT NULL DEFAULT 0,
                    original_signal_ids_json TEXT NOT NULL DEFAULT '[]',
                    evidence_references_json TEXT NOT NULL DEFAULT '[]',
                    correlation_reasons_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incident_cluster_signals (
                    incident_id TEXT NOT NULL,
                    signal_id TEXT NOT NULL,
                    linked_at TEXT NOT NULL,
                    PRIMARY KEY (incident_id, signal_id),
                    FOREIGN KEY (incident_id) REFERENCES incident_clusters (incident_id) ON DELETE CASCADE,
                    FOREIGN KEY (signal_id) REFERENCES incident_signals (signal_id) ON DELETE CASCADE
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS deployment_events (
                    deployment_event_id TEXT PRIMARY KEY,
                    deployment_id TEXT NOT NULL,
                    cluster TEXT NOT NULL,
                    namespace TEXT NOT NULL,
                    workload TEXT NOT NULL,
                    service TEXT,
                    deployment_timestamp TEXT NOT NULL,
                    version_or_revision TEXT NOT NULL DEFAULT 'unknown',
                    image TEXT,
                    source TEXT NOT NULL DEFAULT 'kubernetes',
                    metadata_json TEXT NOT NULL DEFAULT '{}',
                    ingested_at TEXT NOT NULL
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS incident_cluster_deployments (
                    incident_id TEXT NOT NULL,
                    deployment_event_id TEXT NOT NULL,
                    temporal_relationship TEXT NOT NULL,
                    delta_seconds REAL NOT NULL,
                    causation_confirmed INTEGER NOT NULL DEFAULT 0,
                    explanation TEXT NOT NULL,
                    linked_at TEXT NOT NULL,
                    PRIMARY KEY (incident_id, deployment_event_id),
                    FOREIGN KEY (incident_id) REFERENCES incident_clusters (incident_id) ON DELETE CASCADE,
                    FOREIGN KEY (deployment_event_id) REFERENCES deployment_events (deployment_event_id) ON DELETE CASCADE
                )
            """)

            cursor.execute("""
                CREATE TABLE IF NOT EXISTS correlation_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    incident_id TEXT,
                    message TEXT NOT NULL,
                    payload_json TEXT,
                    timestamp TEXT NOT NULL
                )
            """)

            # Explicit post-migration table verification
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
            tables = {row["name"] for row in cursor.fetchall()}
            required_tables = {
                "incident_signals",
                "incident_clusters",
                "incident_cluster_signals",
                "deployment_events",
                "incident_cluster_deployments",
                "correlation_events",
            }
            missing_tables = required_tables - tables
            if missing_tables:
                raise RuntimeError(f"Correlation database migration failed; missing tables: {sorted(missing_tables)}")

            # Explicit column verification for incident_signals
            cursor.execute("PRAGMA table_info(incident_signals)")
            signal_cols = {row["name"] for row in cursor.fetchall()}
            for col in ("signal_id", "source", "signal_type", "severity", "service", "namespace", "workload", "cluster", "timestamp"):
                if col not in signal_cols:
                    raise RuntimeError(f"Correlation schema check failed: missing column '{col}' in incident_signals")

            # Indexes for fast, bounded correlation queries
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_signals_ns_wl_ts ON incident_signals (namespace, workload, timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_signals_service_ts ON incident_signals (service, timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_signals_cluster_ts ON incident_signals (cluster, timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_signals_source_ts ON incident_signals (source, timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_clusters_status_seen ON incident_clusters (status, last_seen DESC);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_clusters_severity_seen ON incident_clusters (severity, last_seen DESC);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_cluster_signals_sig ON incident_cluster_signals (signal_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_deployments_ns_wl_ts ON deployment_events (namespace, workload, deployment_timestamp DESC);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_cluster_deployments_dep ON incident_cluster_deployments (deployment_event_id);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_corr_events_ts ON correlation_events (id);")

            conn.commit()

    def upsert_signals(self, signals: List[IncidentSignal]) -> Tuple[int, int]:
        """
        Persist signals idempotently. When the same canonical signal_id arrives
        from another ingestion path (e.g. Prometheus API + Alertmanager webhook),
        merges missing metadata and preserves alternate evidence references without
        creating duplicate signal rows.
        Returns: (newly_inserted_count, deduplicated_existing_count).
        """
        if not signals:
            return 0, 0

        now = datetime.now(timezone.utc).isoformat()
        inserted = 0
        deduplicated = 0

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            for sig in signals:
                cursor.execute("""
                    INSERT OR IGNORE INTO incident_signals (
                        signal_id, source, signal_type, severity,
                        service, namespace, workload, cluster,
                        timestamp, description, evidence_reference_json,
                        labels_json, metadata_json, ingested_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    sig.signal_id,
                    sig.source,
                    sig.signal_type,
                    sig.severity,
                    sig.service,
                    sig.namespace,
                    sig.workload,
                    sig.cluster,
                    sig.timestamp,
                    sig.description,
                    json.dumps(sig.evidence_reference),
                    json.dumps(sig.labels),
                    json.dumps(sig.metadata),
                    now,
                ))
                if cursor.rowcount > 0:
                    inserted += 1
                else:
                    deduplicated += 1
                    # Preserve source metadata and evidence references from alternate ingestion paths
                    cursor.execute(
                        "SELECT evidence_reference_json, metadata_json FROM incident_signals WHERE signal_id = ?",
                        (sig.signal_id,),
                    )
                    existing_row = cursor.fetchone()
                    if existing_row:
                        merged_ev = _merge_evidence_ref(
                            json.loads(existing_row["evidence_reference_json"] or "{}"),
                            sig.evidence_reference,
                        )
                        merged_meta = _merge_metadata(
                            json.loads(existing_row["metadata_json"] or "{}"),
                            sig.metadata,
                        )
                        new_ev_json = json.dumps(merged_ev)
                        new_meta_json = json.dumps(merged_meta)
                        if (
                            new_ev_json != existing_row["evidence_reference_json"]
                            or new_meta_json != existing_row["metadata_json"]
                        ):
                            cursor.execute(
                                """
                                UPDATE incident_signals
                                SET evidence_reference_json = ?, metadata_json = ?
                                WHERE signal_id = ?
                                """,
                                (new_ev_json, new_meta_json, sig.signal_id),
                            )
            conn.commit()

        return inserted, deduplicated

    def upsert_deployment_events(self, events: List[DeploymentEvent]) -> int:
        """Persist deployment events idempotently. Returns count of newly inserted rows."""
        if not events:
            return 0

        now = datetime.now(timezone.utc).isoformat()
        inserted = 0
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            for ev in events:
                cursor.execute("""
                    INSERT OR IGNORE INTO deployment_events (
                        deployment_event_id, deployment_id, cluster, namespace,
                        workload, service, deployment_timestamp, version_or_revision,
                        image, source, metadata_json, ingested_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    ev.deployment_event_id,
                    ev.deployment_id,
                    ev.cluster,
                    ev.namespace,
                    ev.workload,
                    ev.service,
                    ev.deployment_timestamp,
                    ev.version_or_revision,
                    ev.image,
                    ev.source,
                    json.dumps(ev.metadata),
                    now,
                ))
                if cursor.rowcount > 0:
                    inserted += 1
            conn.commit()
        return inserted

    def list_signals(
        self,
        since_timestamp: Optional[str] = None,
        source: Optional[str] = None,
        namespace: Optional[str] = None,
        workload: Optional[str] = None,
        service: Optional[str] = None,
        limit: int = 200,
    ) -> List[IncidentSignal]:
        clauses: List[str] = []
        params: List[Any] = []

        if since_timestamp:
            clauses.append("timestamp >= ?")
            params.append(since_timestamp)
        if source:
            clauses.append("source = ?")
            params.append(source.lower())
        if namespace:
            clauses.append("namespace = ?")
            params.append(namespace.lower())
        if workload:
            clauses.append("workload = ?")
            params.append(workload.lower())
        if service:
            clauses.append("service = ?")
            params.append(service.lower())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 1000)))

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT * FROM incident_signals {where_sql} ORDER BY timestamp ASC LIMIT ?",
                params,
            )
            return [self._row_to_signal(r) for r in cursor.fetchall()]

    def list_deployment_events(
        self,
        namespace: Optional[str] = None,
        workload: Optional[str] = None,
        since_timestamp: Optional[str] = None,
        limit: int = 100,
    ) -> List[DeploymentEvent]:
        clauses: List[str] = []
        params: List[Any] = []

        if namespace:
            clauses.append("namespace = ?")
            params.append(namespace.lower())
        if workload:
            clauses.append("workload = ?")
            params.append(workload.lower())
        if since_timestamp:
            clauses.append("deployment_timestamp >= ?")
            params.append(since_timestamp)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(limit, 500)))

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT * FROM deployment_events {where_sql} ORDER BY deployment_timestamp DESC LIMIT ?",
                params,
            )
            return [self._row_to_deployment(r) for r in cursor.fetchall()]

    def upsert_cluster(self, cluster: IncidentCluster) -> Tuple[IncidentCluster, bool, bool]:
        """
        Persist or merge an IncidentCluster transactionally.
        Never drops previously linked signal IDs or evidence references.
        Returns: (persisted_cluster, is_new, changed).
        """
        now = datetime.now(timezone.utc).isoformat()
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")

            cursor.execute(
                "SELECT * FROM incident_clusters WHERE incident_id = ?",
                (cluster.incident_id,),
            )
            existing = cursor.fetchone()

            if not existing:
                cursor.execute("""
                    INSERT INTO incident_clusters (
                        incident_id, title, severity, status,
                        affected_services_json, affected_workloads_json,
                        first_seen, last_seen, signal_count,
                        original_signal_ids_json, evidence_references_json,
                        correlation_reasons_json, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    cluster.incident_id,
                    cluster.title,
                    cluster.severity,
                    cluster.status,
                    json.dumps(sorted(set(cluster.affected_services))),
                    json.dumps(sorted(set(cluster.affected_workloads))),
                    cluster.first_seen,
                    cluster.last_seen,
                    len(set(cluster.original_signal_ids)),
                    json.dumps(sorted(set(cluster.original_signal_ids))),
                    json.dumps(cluster.evidence_references),
                    json.dumps(cluster.correlation_reasons),
                    cluster.created_at or now,
                    now,
                ))
                is_new = True
                changed = True
                merged_signal_ids = sorted(set(cluster.original_signal_ids))
            else:
                # Merge existing and incoming cluster data deterministically without losing evidence
                prev_services = set(json.loads(existing["affected_services_json"] or "[]"))
                prev_workloads = set(json.loads(existing["affected_workloads_json"] or "[]"))
                prev_sig_ids = set(json.loads(existing["original_signal_ids_json"] or "[]"))
                prev_refs = json.loads(existing["evidence_references_json"] or "[]")
                prev_reasons = json.loads(existing["correlation_reasons_json"] or "[]")

                merged_services = sorted(prev_services | set(cluster.affected_services))
                merged_workloads = sorted(prev_workloads | set(cluster.affected_workloads))
                merged_signal_ids = sorted(prev_sig_ids | set(cluster.original_signal_ids))
                merged_refs = _dedup_dicts(prev_refs + cluster.evidence_references)
                merged_reasons = _dedup_list(prev_reasons + cluster.correlation_reasons)
                first_seen = min(existing["first_seen"], cluster.first_seen)
                last_seen = max(existing["last_seen"], cluster.last_seen)
                severity = max_severity([existing["severity"], cluster.severity])

                changed = (
                    set(merged_signal_ids) != prev_sig_ids
                    or set(merged_services) != prev_services
                    or set(merged_workloads) != prev_workloads
                    or severity != existing["severity"]
                    or last_seen != existing["last_seen"]
                    or first_seen != existing["first_seen"]
                    or merged_reasons != prev_reasons
                    or merged_refs != prev_refs
                    or cluster.title != existing["title"]
                )
                status = "UPDATED" if (changed and existing["status"] != "RESOLVED") else existing["status"]
                updated_at = now if changed else existing["updated_at"]

                if changed:
                    cursor.execute("""
                        UPDATE incident_clusters
                        SET title = ?, severity = ?, status = ?,
                            affected_services_json = ?, affected_workloads_json = ?,
                            first_seen = ?, last_seen = ?, signal_count = ?,
                            original_signal_ids_json = ?, evidence_references_json = ?,
                            correlation_reasons_json = ?, updated_at = ?
                        WHERE incident_id = ?
                    """, (
                        cluster.title,
                        severity,
                        status,
                        json.dumps(merged_services),
                        json.dumps(merged_workloads),
                        first_seen,
                        last_seen,
                        len(merged_signal_ids),
                        json.dumps(merged_signal_ids),
                        json.dumps(merged_refs),
                        json.dumps(merged_reasons),
                        updated_at,
                        cluster.incident_id,
                    ))
                is_new = False

            # Link every signal to this cluster (idempotent)
            for sig_id in merged_signal_ids:
                cursor.execute("""
                    INSERT OR IGNORE INTO incident_cluster_signals (incident_id, signal_id, linked_at)
                    VALUES (?, ?, ?)
                """, (cluster.incident_id, sig_id, now))

            # Link deployment associations (idempotent upsert; detect real changes)
            for assoc in cluster.deployment_associations:
                cursor.execute(
                    """
                    SELECT temporal_relationship, delta_seconds, explanation
                    FROM incident_cluster_deployments
                    WHERE incident_id = ? AND deployment_event_id = ?
                    """,
                    (cluster.incident_id, assoc.deployment_event_id),
                )
                prev_dep = cursor.fetchone()
                if not prev_dep:
                    cursor.execute("""
                        INSERT INTO incident_cluster_deployments (
                            incident_id, deployment_event_id, temporal_relationship,
                            delta_seconds, causation_confirmed, explanation, linked_at
                        ) VALUES (?, ?, ?, ?, 0, ?, ?)
                    """, (
                        cluster.incident_id,
                        assoc.deployment_event_id,
                        assoc.temporal_relationship,
                        assoc.delta_seconds,
                        assoc.explanation,
                        now,
                    ))
                    changed = True
                elif (
                    prev_dep["temporal_relationship"] != assoc.temporal_relationship
                    or float(prev_dep["delta_seconds"]) != float(assoc.delta_seconds)
                    or prev_dep["explanation"] != assoc.explanation
                ):
                    cursor.execute("""
                        UPDATE incident_cluster_deployments
                        SET temporal_relationship = ?, delta_seconds = ?, explanation = ?, linked_at = ?
                        WHERE incident_id = ? AND deployment_event_id = ?
                    """, (
                        assoc.temporal_relationship,
                        assoc.delta_seconds,
                        assoc.explanation,
                        now,
                        cluster.incident_id,
                        assoc.deployment_event_id,
                    ))
                    changed = True

            conn.commit()

        persisted = self.get_cluster(cluster.incident_id, include_signals=False)
        if not persisted:
            raise RuntimeError(f"Failed to read persisted cluster '{cluster.incident_id}'")
        return persisted, is_new, changed

    def link_deployment_associations(
        self,
        incident_id: str,
        associations: List[DeploymentAssociation],
    ) -> int:
        if not associations:
            return 0
        now = datetime.now(timezone.utc).isoformat()
        count = 0
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("BEGIN IMMEDIATE")
            for assoc in associations:
                cursor.execute("""
                    INSERT INTO incident_cluster_deployments (
                        incident_id, deployment_event_id, temporal_relationship,
                        delta_seconds, causation_confirmed, explanation, linked_at
                    ) VALUES (?, ?, ?, ?, 0, ?, ?)
                    ON CONFLICT(incident_id, deployment_event_id) DO UPDATE SET
                        temporal_relationship = excluded.temporal_relationship,
                        delta_seconds = excluded.delta_seconds,
                        explanation = excluded.explanation,
                        linked_at = excluded.linked_at
                """, (
                    incident_id,
                    assoc.deployment_event_id,
                    assoc.temporal_relationship,
                    assoc.delta_seconds,
                    assoc.explanation,
                    now,
                ))
                count += 1
            conn.commit()
        return count

    def list_clusters(
        self,
        status: Optional[str] = None,
        severity: Optional[str] = None,
        service: Optional[str] = None,
        namespace: Optional[str] = None,
        limit: int = 50,
    ) -> List[IncidentCluster]:
        clauses: List[str] = []
        params: List[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status.upper())
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        fetch_limit = max(1, min(limit * 3 if (service or namespace) else limit, 500))
        params.append(fetch_limit)

        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                f"SELECT * FROM incident_clusters {where_sql} ORDER BY last_seen DESC LIMIT ?",
                params,
            )
            rows = cursor.fetchall()
            clusters: List[IncidentCluster] = []
            for row in rows:
                dep_assocs = self._get_cluster_deployments(conn, row["incident_id"])
                cluster = self._row_to_cluster(row, deployment_associations=dep_assocs)
                if service and service.lower() not in cluster.affected_services:
                    continue
                if namespace and not any(w.startswith(f"{namespace.lower()}/") for w in cluster.affected_workloads):
                    continue
                clusters.append(cluster)
                if len(clusters) >= limit:
                    break
            return clusters

    def get_cluster(self, incident_id: str, include_signals: bool = True) -> Optional[IncidentCluster]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM incident_clusters WHERE incident_id = ?", (incident_id,))
            row = cursor.fetchone()
            if not row:
                return None

            dep_assocs = self._get_cluster_deployments(conn, incident_id)
            signals: List[IncidentSignal] = []
            if include_signals:
                cursor.execute("""
                    SELECT s.* FROM incident_signals s
                    JOIN incident_cluster_signals cs ON cs.signal_id = s.signal_id
                    WHERE cs.incident_id = ?
                    ORDER BY s.timestamp ASC
                """, (incident_id,))
                signals = [self._row_to_signal(r) for r in cursor.fetchall()]

            return self._row_to_cluster(row, deployment_associations=dep_assocs, signals=signals)

    def add_event(
        self,
        event_type: str,
        message: str,
        incident_id: Optional[str] = None,
        payload: Optional[Dict[str, Any]] = None,
    ) -> CorrelationEvent:
        now = datetime.now(timezone.utc).isoformat()
        payload_str = json.dumps(payload) if payload is not None else None
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO correlation_events (event_type, incident_id, message, payload_json, timestamp)
                VALUES (?, ?, ?, ?, ?)
            """, (event_type, incident_id, message, payload_str, now))
            event_id = cursor.lastrowid
            conn.commit()
        return CorrelationEvent(
            event_id=event_id,
            event_type=event_type,
            incident_id=incident_id,
            message=message,
            payload=payload,
            timestamp=now,
        )

    def get_events(self, after_id: Optional[int] = None, limit: int = 100) -> List[CorrelationEvent]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            if after_id is not None:
                cursor.execute(
                    "SELECT * FROM correlation_events WHERE id > ? ORDER BY id ASC LIMIT ?",
                    (after_id, limit),
                )
            else:
                cursor.execute(
                    "SELECT * FROM correlation_events ORDER BY id ASC LIMIT ?",
                    (limit,),
                )
            rows = cursor.fetchall()
            return [
                CorrelationEvent(
                    event_id=r["id"],
                    event_type=r["event_type"],
                    incident_id=r["incident_id"],
                    message=r["message"],
                    payload=json.loads(r["payload_json"]) if r["payload_json"] else None,
                    timestamp=r["timestamp"],
                )
                for r in rows
            ]

    def _get_cluster_deployments(
        self, conn: sqlite3.Connection, incident_id: str
    ) -> List[DeploymentAssociation]:
        cursor = conn.cursor()
        cursor.execute("""
            SELECT d.*, cd.temporal_relationship, cd.delta_seconds, cd.explanation
            FROM incident_cluster_deployments cd
            JOIN deployment_events d ON d.deployment_event_id = cd.deployment_event_id
            WHERE cd.incident_id = ?
            ORDER BY d.deployment_timestamp DESC
        """, (incident_id,))
        assocs: List[DeploymentAssociation] = []
        for r in cursor.fetchall():
            assocs.append(DeploymentAssociation(
                deployment_event_id=r["deployment_event_id"],
                deployment_id=r["deployment_id"],
                workload=r["workload"],
                namespace=r["namespace"],
                deployment_timestamp=r["deployment_timestamp"],
                version_or_revision=r["version_or_revision"],
                image=r["image"],
                temporal_relationship=r["temporal_relationship"],
                delta_seconds=float(r["delta_seconds"]),
                causation_confirmed=False,
                explanation=r["explanation"],
            ))
        return assocs

    def _row_to_signal(self, row: sqlite3.Row) -> IncidentSignal:
        return IncidentSignal(
            signal_id=row["signal_id"],
            source=row["source"],
            signal_type=row["signal_type"],
            severity=row["severity"],
            service=row["service"],
            namespace=row["namespace"],
            workload=row["workload"],
            cluster=row["cluster"],
            timestamp=row["timestamp"],
            description=row["description"],
            evidence_reference=json.loads(row["evidence_reference_json"] or "{}"),
            labels=json.loads(row["labels_json"] or "{}"),
            metadata=json.loads(row["metadata_json"] or "{}"),
        )

    def _row_to_deployment(self, row: sqlite3.Row) -> DeploymentEvent:
        return DeploymentEvent(
            deployment_event_id=row["deployment_event_id"],
            deployment_id=row["deployment_id"],
            cluster=row["cluster"],
            namespace=row["namespace"],
            workload=row["workload"],
            service=row["service"],
            deployment_timestamp=row["deployment_timestamp"],
            version_or_revision=row["version_or_revision"],
            image=row["image"],
            source=row["source"],
            metadata=json.loads(row["metadata_json"] or "{}"),
        )

    def _row_to_cluster(
        self,
        row: sqlite3.Row,
        deployment_associations: Optional[List[DeploymentAssociation]] = None,
        signals: Optional[List[IncidentSignal]] = None,
    ) -> IncidentCluster:
        return IncidentCluster(
            incident_id=row["incident_id"],
            title=row["title"],
            severity=row["severity"],
            status=row["status"],
            affected_services=json.loads(row["affected_services_json"] or "[]"),
            affected_workloads=json.loads(row["affected_workloads_json"] or "[]"),
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            signal_count=row["signal_count"],
            original_signal_ids=json.loads(row["original_signal_ids_json"] or "[]"),
            evidence_references=json.loads(row["evidence_references_json"] or "[]"),
            correlation_reasons=json.loads(row["correlation_reasons_json"] or "[]"),
            deployment_associations=deployment_associations or [],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            signals=signals or [],
        )


def _dedup_list(items: List[str]) -> List[str]:
    seen = set()
    result = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _dedup_dicts(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    result = []
    for item in items:
        key = json.dumps(item, sort_keys=True)
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


def _merge_evidence_ref(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    """Merge evidence references from different ingestion paths for the same canonical signal."""
    merged = dict(existing)
    if not incoming:
        return merged

    # Preserve distinct ingestion paths
    paths: List[str] = []
    for src_dict in (existing, incoming):
        p = src_dict.get("ingestion_path")
        if p and p not in paths:
            paths.append(str(p))
        for alt_p in src_dict.get("ingestion_paths", []):
            if alt_p and str(alt_p) not in paths:
                paths.append(str(alt_p))
    if paths:
        merged["ingestion_paths"] = paths

    # Fill missing scalar keys without overwriting existing primary fields
    for k, v in incoming.items():
        if k not in ("alternate_references", "ingestion_paths") and (k not in merged or merged[k] is None):
            merged[k] = v

    # Preserve distinct secondary reference snapshots when coming from another path
    inc_path = incoming.get("ingestion_path")
    ex_path = existing.get("ingestion_path")
    if inc_path and ex_path and inc_path != ex_path:
        clean_inc = {k: v for k, v in incoming.items() if k != "alternate_references"}
        alts = list(merged.get("alternate_references") or [])
        if clean_inc not in alts:
            alts.append(clean_inc)
            merged["alternate_references"] = alts

    return merged


def _merge_metadata(existing: Dict[str, Any], incoming: Dict[str, Any]) -> Dict[str, Any]:
    """Merge metadata dicts across ingestion paths without losing previously recorded fields."""
    merged = dict(existing)
    if not incoming:
        return merged

    paths: List[str] = []
    for src_dict in (existing, incoming):
        p = src_dict.get("ingestion_path")
        if p and p not in paths:
            paths.append(str(p))
        for alt_p in src_dict.get("ingestion_paths", []):
            if alt_p and str(alt_p) not in paths:
                paths.append(str(alt_p))
    if paths:
        merged["ingestion_paths"] = paths

    for k, v in incoming.items():
        if k == "annotations" and isinstance(v, dict):
            ann = dict(merged.get("annotations") or {})
            for ak, av in v.items():
                if ak not in ann or not ann[ak]:
                    ann[ak] = av
            merged["annotations"] = ann
        elif k not in ("ingestion_paths",) and (k not in merged or merged[k] is None):
            merged[k] = v

    return merged

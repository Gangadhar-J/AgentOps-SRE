from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest

from agentops.api.app import create_app
from agentops.clients.kubernetes import KubernetesInvestigationClient
from agentops.correlation.collectors import SignalCollector, SignalNormalizer
from agentops.correlation.engine import CorrelationEngine
from agentops.correlation.models import (
    DeploymentEvent,
    IncidentSignal,
    deterministic_signal_id,
)
from agentops.correlation.service import CorrelationService
from agentops.correlation.store import CorrelationStore
from agentops.worker.store import JobStore


def _ts(base: datetime, offset_seconds: int = 0) -> str:
    return (base + timedelta(seconds=offset_seconds)).isoformat()


def _make_signal(
    source: str,
    signal_type: str,
    namespace: str,
    workload: str,
    service: str,
    timestamp: str,
    severity: str = "WARNING",
    cluster: str = "local-cluster",
    identity: str = "",
    description: str = "test signal",
    evidence_ref: dict | None = None,
) -> IncidentSignal:
    sig_id = deterministic_signal_id(
        source=source,
        signal_type=signal_type,
        cluster=cluster,
        namespace=namespace,
        workload=workload,
        identity_key=identity or f"{signal_type}:{timestamp}",
    )
    return IncidentSignal(
        signal_id=sig_id,
        source=source,
        signal_type=signal_type,
        severity=severity,
        service=service,
        namespace=namespace,
        workload=workload,
        cluster=cluster,
        timestamp=timestamp,
        description=description,
        evidence_reference=evidence_ref or {"source": source, "ref_type": "test", "query_or_path": signal_type},
    )


def test_five_related_signals_produce_one_cluster():
    base = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    signals = [
        _make_signal("prometheus", "alert.HighErrorRate", "shop", "orders-api", "orders-api", _ts(base, 0), "ERROR", identity="p1"),
        _make_signal("prometheus", "alert.HighLatency", "shop", "orders-api", "orders-api", _ts(base, 30), "WARNING", identity="p2"),
        _make_signal("loki", "log.db_timeout", "shop", "orders-api", "orders-api", _ts(base, 60), "ERROR", identity="l1"),
        _make_signal("kubernetes", "k8s.pod.crashloopbackoff", "shop", "orders-api", "orders-api", _ts(base, 90), "CRITICAL", identity="k1"),
        _make_signal("kubernetes", "k8s.event.backoff", "shop", "orders-api", "orders-api", _ts(base, 120), "ERROR", identity="k2"),
    ]

    engine = CorrelationEngine(window_seconds=600)
    clusters = engine.correlate(signals)

    assert len(clusters) == 1
    c = clusters[0]
    assert c.signal_count == 5
    assert set(c.original_signal_ids) == {s.signal_id for s in signals}
    assert c.severity == "CRITICAL"
    assert c.affected_workloads == ["shop/orders-api"]
    assert c.affected_services == ["orders-api"]
    assert len(c.evidence_references) == 5
    assert any("orders-api" in r for r in c.correlation_reasons)
    assert any("3 telemetry sources" in r for r in c.correlation_reasons)


def test_unrelated_services_remain_separate_even_same_timestamp():
    base = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    ts = _ts(base, 0)
    signals = [
        _make_signal("prometheus", "alert.HighErrorRate", "payments", "billing-svc", "billing-svc", ts, "CRITICAL", identity="a"),
        _make_signal("prometheus", "alert.HighLatency", "search", "catalog-api", "catalog-api", ts, "WARNING", identity="b"),
    ]

    engine = CorrelationEngine(window_seconds=600)
    clusters = engine.correlate(signals)

    assert len(clusters) == 2
    workloads = {tuple(c.affected_workloads) for c in clusters}
    assert workloads == {("payments/billing-svc",), ("search/catalog-api",)}


def test_signals_outside_time_window_remain_separate():
    base = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    signals = [
        _make_signal("prometheus", "alert.HighErrorRate", "shop", "orders-api", "orders-api", _ts(base, 0), "ERROR", identity="early"),
        _make_signal("prometheus", "alert.HighErrorRate", "shop", "orders-api", "orders-api", _ts(base, 900), "ERROR", identity="late"),
    ]

    engine = CorrelationEngine(window_seconds=300)
    clusters = engine.correlate(signals)

    assert len(clusters) == 2


def test_signals_across_different_clusters_remain_separate():
    base = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    ts = _ts(base, 0)
    signals = [
        _make_signal("prometheus", "alert.HighErrorRate", "shop", "orders-api", "orders-api", ts, cluster="prod-us"),
        _make_signal("prometheus", "alert.HighErrorRate", "shop", "orders-api", "orders-api", ts, cluster="prod-eu"),
    ]

    engine = CorrelationEngine(window_seconds=600)
    clusters = engine.correlate(signals)

    assert len(clusters) == 2


def test_explicit_dependency_edge_correlates_services():
    base = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    signals = [
        _make_signal("prometheus", "alert.HighErrorRate", "shop", "checkout-api", "checkout-api", _ts(base, 0), "ERROR", identity="d1"),
        _make_signal("kubernetes", "k8s.pod.oomkilled", "db", "orders-db", "orders-db", _ts(base, 45), "CRITICAL", identity="d2"),
        _make_signal("prometheus", "alert.CpuHigh", "analytics", "report-job", "report-job", _ts(base, 10), "WARNING", identity="d3"),
    ]

    engine = CorrelationEngine(
        window_seconds=600,
        dependencies={"checkout-api": ["orders-db"]},
    )
    clusters = engine.correlate(signals)

    assert len(clusters) == 2
    paired = next(c for c in clusters if c.signal_count == 2)
    assert set(paired.affected_services) == {"checkout-api", "orders-db"}
    assert any("dependency edge" in r.lower() for r in paired.correlation_reasons)


def test_duplicate_signal_ingestion_and_loki_pattern_dedup(tmp_path):
    store = CorrelationStore(db_path=str(tmp_path / "corr.db"))
    base = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)

    raw_logs = [
        {
            "timestamp_ns": str(int((base + timedelta(seconds=i)).timestamp() * 1e9)),
            "labels": {"namespace": "shop", "app": "orders-api", "pod": "orders-api-7d4b9c8b7f-x9w2z"},
            "level": "ERROR",
            "error_type": "TimeoutError",
            "message": f"Database timeout for request 12345678-1234-1234-1234-12345678901{i}",
            "request_id": f"req-{i}",
        }
        for i in range(5)
    ]

    loki_signals = SignalNormalizer.from_loki_logs(
        raw_logs,
        logql='{namespace="shop"} |= "ERROR"',
        namespace="shop",
    )
    # Five repeated identical error patterns collapse into 1 signal with count=5
    assert len(loki_signals) == 1
    assert loki_signals[0].metadata["occurrence_count"] == 5
    assert loki_signals[0].evidence_reference["query_or_path"] == '{namespace="shop"} |= "ERROR"'

    ins1, dedup1 = store.upsert_signals(loki_signals)
    ins2, dedup2 = store.upsert_signals(loki_signals)
    assert (ins1, dedup1) == (1, 0)
    assert (ins2, dedup2) == (0, 1)


def test_repeated_processing_no_duplicate_clusters_and_incremental_update(tmp_path):
    db_path = str(tmp_path / "corr.db")
    store = CorrelationStore(db_path=db_path)
    svc = CorrelationService(store=store, collector=MagicMock(), window_seconds=600)

    now = datetime.now(timezone.utc)
    batch1 = [
        _make_signal("prometheus", "alert.HighErrorRate", "shop", "orders-api", "orders-api", _ts(now, -120), "WARNING", identity="b1"),
        _make_signal("loki", "log.error", "shop", "orders-api", "orders-api", _ts(now, -90), "ERROR", identity="b2"),
    ]

    summary1 = svc.run_correlation(collect_live=False, extra_signals=batch1, lookback_seconds=1800)
    assert summary1.clusters_created == 1
    assert summary1.clusters_total == 1

    # Re-run exact same batch — must not duplicate cluster or signals
    summary2 = svc.run_correlation(collect_live=False, extra_signals=batch1, lookback_seconds=1800)
    assert summary2.signals_persisted == 0
    assert summary2.signals_deduplicated == 2
    assert summary2.clusters_created == 0
    assert summary2.clusters_total == 1
    assert summary2.incident_ids == summary1.incident_ids

    # Add a 3rd CRITICAL signal for the same workload — must update existing cluster
    batch2 = [
        _make_signal("kubernetes", "k8s.pod.oomkilled", "shop", "orders-api", "orders-api", _ts(now, -30), "CRITICAL", identity="b3"),
    ]
    summary3 = svc.run_correlation(collect_live=False, extra_signals=batch2, lookback_seconds=1800)
    assert summary3.clusters_created == 0
    assert summary3.clusters_updated == 1
    assert summary3.incident_ids == summary1.incident_ids

    # Simulate application restart with a fresh CorrelationStore instance
    restarted_store = CorrelationStore(db_path=db_path)
    persisted = restarted_store.get_cluster(summary1.incident_ids[0], include_signals=True)
    assert persisted is not None
    assert persisted.signal_count == 3
    assert persisted.severity == "CRITICAL"
    assert persisted.status == "UPDATED"
    assert len(persisted.signals) == 3


def test_missing_optional_metadata_and_secret_sanitization():
    sig = SignalNormalizer.from_prometheus_alert(
        {
            "labels": {
                "alertname": "DiskPressure",
                "api_key": "super-secret-value",
            },
            "annotations": {
                "summary": "Node disk usage high Bearer eyJhbGciOiJIUzI1NiJ9.token",
            },
        }
    )
    assert sig is not None
    assert sig.severity == "WARNING"
    assert sig.namespace == "default"
    assert sig.labels["api_key"] == "[REDACTED]"
    assert "eyJhbGciOiJIUzI1NiJ9" not in sig.description
    assert "[REDACTED]" in sig.description

    # Malformed alerts safely return None
    assert SignalNormalizer.from_prometheus_alert({}) is None
    assert SignalNormalizer.from_prometheus_alert("not-a-dict") is None  # type: ignore[arg-type]
    assert SignalNormalizer.from_k8s_event({"type": "Normal", "reason": "Scheduled"}, namespace="default") is None


def test_deployment_event_temporal_association_never_claims_causation():
    base = datetime(2026, 12, 18, 12, 0, 0, tzinfo=timezone.utc)
    signals = [
        _make_signal("prometheus", "alert.HighErrorRate", "shop", "orders-api", "orders-api", _ts(base, 0), "ERROR", identity="dep1"),
        _make_signal("kubernetes", "k8s.pod.crashloopbackoff", "shop", "orders-api", "orders-api", _ts(base, 180), "CRITICAL", identity="dep2"),
    ]

    deployments = [
        DeploymentEvent(
            deployment_event_id="dep-prev",
            deployment_id="shop/orders-api/orders-api-abc123",
            cluster="local-cluster",
            namespace="shop",
            workload="orders-api",
            deployment_timestamp=_ts(base, -300),  # 5 min before incident
            version_or_revision="4",
            image="orders-api:v1.4.0",
        ),
        DeploymentEvent(
            deployment_event_id="dep-conc",
            deployment_id="shop/orders-api/orders-api-def456",
            cluster="local-cluster",
            namespace="shop",
            workload="orders-api",
            deployment_timestamp=_ts(base, 60),  # during incident
            version_or_revision="5",
            image="orders-api:v1.4.1",
        ),
        DeploymentEvent(
            deployment_event_id="dep-old",
            deployment_id="shop/orders-api/orders-api-old",
            cluster="local-cluster",
            namespace="shop",
            workload="orders-api",
            deployment_timestamp=_ts(base, -7200),  # 2h before — outside 30m window
            version_or_revision="3",
            image="orders-api:v1.3.0",
        ),
    ]

    engine = CorrelationEngine(window_seconds=600, deployment_window_seconds=1800)
    clusters = engine.correlate(signals, deployments=deployments)

    assert len(clusters) == 1
    assocs = clusters[0].deployment_associations
    assert len(assocs) == 2
    by_id = {a.deployment_event_id: a for a in assocs}
    assert by_id["dep-prev"].temporal_relationship == "PRECEDED_INCIDENT"
    assert by_id["dep-prev"].causation_confirmed is False
    assert "not confirmed" in by_id["dep-prev"].explanation.lower()
    assert by_id["dep-conc"].temporal_relationship == "CONCURRENT_WITH_INCIDENT"
    assert by_id["dep-conc"].causation_confirmed is False
    assert "dep-old" not in by_id


def test_partial_integration_failures_handled_gracefully():
    prom = MagicMock()
    prom.get_firing_alerts.side_effect = ConnectionError("Prometheus unreachable")

    loki = MagicMock()
    loki.is_available.return_value = False

    k8s = MagicMock()
    k8s.is_available.return_value = True
    k8s.get_pod_health_summaries.return_value = [
        {
            "pod_name": "orders-api-7d4b9c8b7f-x9w2z",
            "namespace": "shop",
            "phase": "Running",
            "is_ready": False,
            "restart_count": 6,
            "current_state_reason": "CrashLoopBackOff",
            "last_termination_reason": "Error",
            "last_exit_code": 1,
            "node_name": "node-1",
        }
    ]
    k8s.get_warning_events.return_value = []
    k8s.get_deployment_rollouts.return_value = []

    collector = SignalCollector(prom_client=prom, loki_client=loki, k8s_client=k8s)
    sigs, deps, statuses = collector.collect_all(namespaces=["shop"], lookback_seconds=600)

    by_src = {s.source: s for s in statuses}
    assert by_src["prometheus"].available is False
    assert "Prometheus unreachable" in (by_src["prometheus"].error or "")
    assert by_src["loki"].available is False
    assert by_src["kubernetes"].available is True
    assert by_src["kubernetes"].signals_collected == 1
    assert len(sigs) == 1
    assert sigs[0].workload == "orders-api"
    assert deps == []


def test_api_endpoints_and_alert_webhook_correlation(tmp_path):
    from agentops.incident.orchestrator import IncidentWorkflowManager
    from agentops.security.approval import ApprovalManager
    from agentops.security.gateway import SecurityGateway
    from agentops.security.storage import SQLiteApprovalStore

    db_path = str(tmp_path / "api_corr.db")
    job_store = JobStore(db_path=db_path)
    corr_store = CorrelationStore(db_path=db_path)
    approval_mgr = ApprovalManager(storage=SQLiteApprovalStore(db_path=db_path))
    workflow = IncidentWorkflowManager(
        gateway=SecurityGateway(approval_manager=approval_mgr),
        approval_manager=approval_mgr,
    )

    prom = MagicMock()
    prom.get_firing_alerts.return_value = []
    loki = MagicMock()
    loki.is_available.return_value = False
    k8s = MagicMock()
    k8s.is_available.return_value = False
    corr_svc = CorrelationService(
        store=corr_store,
        collector=SignalCollector(prom_client=prom, loki_client=loki, k8s_client=k8s),
    )

    app = create_app(
        workflow_manager=workflow,
        job_store=job_store,
        start_worker=False,
        correlation_service=corr_svc,
    )
    app.config["TESTING"] = True
    client = app.test_client()

    # Dispatch two related Alertmanager alerts -> should correlate into 1 cluster and enqueue investigation only
    now_iso = datetime.now(timezone.utc).isoformat()
    webhook_payload = {
        "version": "4",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {"alertname": "HighErrorRate", "namespace": "shop", "app": "checkout-svc", "severity": "error"},
                "annotations": {"summary": "5xx error rate spike"},
                "startsAt": now_iso,
                "fingerprint": "fp-1",
            },
            {
                "status": "firing",
                "labels": {"alertname": "HighLatency", "namespace": "shop", "app": "checkout-svc", "severity": "warning"},
                "annotations": {"summary": "p95 latency elevated"},
                "startsAt": now_iso,
                "fingerprint": "fp-2",
            },
        ],
    }
    resp = client.post("/api/v1/alerts", json=webhook_payload)
    assert resp.status_code in (200, 202)

    # Verify cluster list
    list_resp = client.get("/api/incidents/clusters")
    assert list_resp.status_code == 200
    clusters = list_resp.get_json()["clusters"]
    assert len(clusters) == 1
    cid = clusters[0]["incident_id"]
    assert clusters[0]["signal_count"] == 2

    # Verify cluster detail includes original signals
    detail_resp = client.get(f"/api/incidents/clusters/{cid}")
    assert detail_resp.status_code == 200
    detail = detail_resp.get_json()["cluster"]
    assert len(detail["signals"]) == 2
    assert len(detail["correlation_reasons"]) >= 1

    # Verify signals endpoint
    sig_resp = client.get("/api/incidents/signals?source=prometheus")
    assert sig_resp.status_code == 200
    assert sig_resp.get_json()["count"] == 2

    # Verify run correlation endpoint reports partial unavailability cleanly
    run_resp = client.post("/api/correlation/run", json={"namespaces": ["shop"], "collect_live": True})
    assert run_resp.status_code == 200
    run_data = run_resp.get_json()
    assert run_data["status"] == "ok"
    assert len(run_data["source_status"]) == 3

    # Verify invalid namespace rejected
    bad_resp = client.post("/api/correlation/run", json={"namespaces": ["BAD_NS!"]})
    assert bad_resp.status_code == 400

    # Verify unknown cluster returns 404
    assert client.get("/api/incidents/clusters/inc-does-not-exist").status_code == 404

    # Verify SSE endpoint streams persisted correlation events
    stream_resp = client.get("/api/correlation/stream?max_seconds=1")
    assert stream_resp.status_code == 200
    assert "text/event-stream" in stream_resp.content_type
    body = stream_resp.data.decode("utf-8")
    assert "cluster_created" in body or "correlation_completed" in body

    # Verify deployments endpoint works
    dep_resp = client.get("/api/incidents/deployments")
    assert dep_resp.status_code == 200
    assert dep_resp.get_json()["status"] == "ok"


def test_k8s_get_deployment_rollouts_is_read_only():
    client = KubernetesInvestigationClient()
    called_commands = []

    def fake_run(args):
        called_commands.append(args)
        if "deployments" in args:
            return {
                "items": [
                    {
                        "metadata": {
                            "name": "checkout-svc",
                            "namespace": "shop",
                            "annotations": {"deployment.kubernetes.io/revision": "2"},
                            "labels": {"app": "checkout-svc"},
                            "creationTimestamp": "2026-12-18T11:50:00Z",
                            "uid": "dep-uid-1",
                        },
                        "spec": {
                            "template": {
                                "spec": {"containers": [{"image": "checkout:v2"}]}
                            }
                        },
                    }
                ]
            }
        return {
            "items": [
                {
                    "metadata": {
                        "name": "checkout-svc-7a8b9c0d1e",
                        "ownerReferences": [{"kind": "Deployment", "name": "checkout-svc"}],
                        "annotations": {"deployment.kubernetes.io/revision": "2"},
                        "creationTimestamp": "2026-12-18T11:55:00Z",
                        "uid": "rs-uid-2",
                    },
                    "spec": {
                        "template": {
                            "spec": {"containers": [{"image": "checkout:v2"}]}
                        }
                    },
                }
            ]
        }

    client._run_read_only_cmd = fake_run  # type: ignore[method-assign]
    rollouts = client.get_deployment_rollouts("shop")
    assert len(rollouts) == 1
    assert rollouts[0]["revision"] == "2"
    assert rollouts[0]["image"] == "checkout:v2"
    assert rollouts[0]["deployment_id"] == "shop/checkout-svc/checkout-svc-7a8b9c0d1e"
    assert all(cmd[0] == "kubectl" and cmd[1] == "get" for cmd in called_commands)


@pytest.mark.unit
def test_api_routes_reject_mutating_correlation_side_effects(tmp_path):
    """Ensure correlation ingestion never creates approval records or executes remediation."""
    from agentops.incident.orchestrator import IncidentWorkflowManager
    from agentops.security.approval import ApprovalManager
    from agentops.security.gateway import SecurityGateway
    from agentops.security.storage import SQLiteApprovalStore

    db_path = str(tmp_path / "sec_corr.db")
    job_store = JobStore(db_path=db_path)
    corr_store = CorrelationStore(db_path=db_path)
    approval_store = SQLiteApprovalStore(db_path=db_path)
    approval_mgr = ApprovalManager(storage=approval_store)
    workflow = IncidentWorkflowManager(
        gateway=SecurityGateway(approval_manager=approval_mgr),
        approval_manager=approval_mgr,
    )
    app = create_app(
        workflow_manager=workflow,
        job_store=job_store,
        start_worker=False,
        correlation_service=CorrelationService(store=corr_store),
    )
    app.config["TESTING"] = True
    client = app.test_client()

    client.post(
        "/api/v1/alerts",
        json={
            "version": "4",
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {"alertname": "OOMKilled", "namespace": "demo", "app": "demo-app", "severity": "critical"},
                    "annotations": {"summary": "OOMKilled"},
                }
            ],
        },
    )
    approvals_resp = client.get("/api/approvals")
    assert approvals_resp.status_code == 200
    assert approvals_resp.get_json().get("approvals", []) == []


def test_canonical_alert_identity_deduplicates_prometheus_and_alertmanager(tmp_path):
    """
    Regression test for v0.10.1 live finding: the same firing alert arriving from
    Prometheus /api/v1/alerts (no fingerprint, activeAt) and Alertmanager webhook
    (fingerprint, startsAt) must deduplicate to the same signal_id while preserving
    metadata and evidence references from both ingestion paths.
    """
    store = CorrelationStore(db_path=str(tmp_path / "canon.db"))

    prom_sig = SignalNormalizer.from_prometheus_alert(
        {
            "state": "firing",
            "activeAt": "2026-12-18T18:11:33.745507878Z",
            "value": "1.1321587557256088e+01",
            "labels": {
                "alertname": "DemoAppHighErrorRate",
                "app": "demo-app",
                "namespace": "demo",
                "severity": "critical",
            },
            "annotations": {
                "summary": "Elevated HTTP 5xx error rate detected in demo/demo-app",
            },
        },
        cluster="agentops",
    )

    am_sig = SignalNormalizer.from_alertmanager_item(
        status="firing",
        labels={
            "alertname": "DemoAppHighErrorRate",
            "namespace": "demo",
            "app": "demo-app",
            "severity": "critical",
        },
        annotations={
            "summary": "Elevated HTTP 5xx error rate detected in demo/demo-app",
            "description": "HTTP error rate exceeds 5% threshold over a 2m sliding window.",
        },
        starts_at="2026-12-18T18:11:48.745Z",
        fingerprint="10b6e03b3997e056",
        generator_url="http://prometheus:9090/graph?g0.expr=test",
        cluster="agentops",
    )

    assert prom_sig is not None and am_sig is not None
    assert prom_sig.signal_id == am_sig.signal_id

    ins1, dedup1 = store.upsert_signals([prom_sig])
    ins2, dedup2 = store.upsert_signals([am_sig])
    assert (ins1, dedup1) == (1, 0)
    assert (ins2, dedup2) == (0, 1)

    persisted = store.list_signals()
    assert len(persisted) == 1
    sig = persisted[0]
    assert set(sig.evidence_reference["ingestion_paths"]) == {"prometheus_api", "alertmanager_webhook"}
    assert sig.evidence_reference["alertmanager_fingerprint"] == "10b6e03b3997e056"
    assert sig.evidence_reference["value"] == "1.1321587557256088e+01"
    assert len(sig.evidence_reference["alternate_references"]) == 1
    assert sig.metadata["generator_url"] == "http://prometheus:9090/graph?g0.expr=test"
    assert sig.metadata["alertmanager_fingerprint"] == "10b6e03b3997e056"


def test_canonical_alert_identity_keeps_distinct_alerts_separate():
    base_labels = {"alertname": "HighErrorRate", "namespace": "demo", "app": "demo-app"}
    s1 = SignalNormalizer.from_prometheus_alert({"labels": base_labels}, cluster="agentops")
    s_diff_name = SignalNormalizer.from_prometheus_alert(
        {"labels": {**base_labels, "alertname": "HighLatency"}}, cluster="agentops"
    )
    s_diff_pod = SignalNormalizer.from_prometheus_alert(
        {"labels": {**base_labels, "pod": "demo-app-aaa"}}, cluster="agentops"
    )
    s_diff_pod2 = SignalNormalizer.from_prometheus_alert(
        {"labels": {**base_labels, "pod": "demo-app-bbb"}}, cluster="agentops"
    )
    s_missing_opt = SignalNormalizer.from_prometheus_alert(
        {"labels": {"alertname": "HighErrorRate"}}, cluster="agentops"
    )
    s_same_diff_sev = SignalNormalizer.from_prometheus_alert(
        {"labels": {**base_labels, "severity": "warning"}}, cluster="agentops"
    )

    assert s1 and s_diff_name and s_diff_pod and s_diff_pod2 and s_missing_opt and s_same_diff_sev
    assert s1.signal_id == s_same_diff_sev.signal_id
    assert len({s1.signal_id, s_diff_name.signal_id, s_diff_pod.signal_id, s_diff_pod2.signal_id, s_missing_opt.signal_id}) == 5


def test_accurate_cluster_update_metrics_on_identical_rerun(tmp_path):
    """
    Regression test for v0.10.1 live finding: repeated identical correlation runs
    must report clusters_updated == 0 and avoid emitting redundant cluster_updated events.
    """
    store = CorrelationStore(db_path=str(tmp_path / "metrics.db"))
    svc = CorrelationService(store=store, collector=MagicMock(), window_seconds=600)

    now = datetime.now(timezone.utc)
    batch1 = [
        _make_signal("prometheus", "alert.HighErrorRate", "shop", "orders-api", "orders-api", _ts(now, -120), "WARNING", identity="m1"),
        _make_signal("loki", "log.error", "shop", "orders-api", "orders-api", _ts(now, -90), "ERROR", identity="m2"),
    ]

    r1 = svc.run_correlation(collect_live=False, extra_signals=batch1, lookback_seconds=1800)
    assert r1.clusters_created == 1
    assert r1.clusters_updated == 0

    # Re-run exact same batch — zero created, zero updated
    r2 = svc.run_correlation(collect_live=False, extra_signals=batch1, lookback_seconds=1800)
    assert r2.clusters_created == 0
    assert r2.clusters_updated == 0
    assert r2.incident_ids == r1.incident_ids

    # Add a genuinely new signal -> clusters_updated == 1
    batch2 = [
        _make_signal("kubernetes", "k8s.pod.oomkilled", "shop", "orders-api", "orders-api", _ts(now, -30), "CRITICAL", identity="m3"),
    ]
    r3 = svc.run_correlation(collect_live=False, extra_signals=batch2, lookback_seconds=1800)
    assert r3.clusters_created == 0
    assert r3.clusters_updated == 1
    assert r3.incident_ids == r1.incident_ids

    # Re-run again with no new changes -> clusters_updated MUST drop back to 0
    r4 = svc.run_correlation(collect_live=False, extra_signals=batch2, lookback_seconds=1800)
    assert r4.clusters_created == 0
    assert r4.clusters_updated == 0
    assert r4.incident_ids == r1.incident_ids

    # Only 1 cluster_updated event should exist in the SSE event log
    events = store.get_events()
    updated_events = [e for e in events if e.event_type == "cluster_updated"]
    assert len(updated_events) == 1

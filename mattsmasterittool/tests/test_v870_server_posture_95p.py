"""Tests for 95-Pillar Enterprise Server Posture Milestone (Pillars 91-95)."""
from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit95.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.p4.auditlog as auditlog
    import app.p4.certauto as certauto
    import app.p4.container_agent as container_agent
    import app.p4.dcimx as dcimx
    import app.p4.enterprise_connectors as entconn
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (auditlog, certauto, container_agent, dcimx, entconn, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (auditlog, certauto, container_agent, dcimx, entconn, grc)


def test_95_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (auditlog, certauto, container_agent, dcimx, entconn, grc) = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    old_48h = (now - timedelta(hours=50)).isoformat()
    old_72h = (now - timedelta(hours=72)).isoformat()

    # Pillar 91: audit_anchors (stale + unsigned + missing head_hash)
    db.ex(
        "INSERT INTO audit_anchors(ts, last_id, head_hash, sig) VALUES (?, 10, '', '')",
        (old_48h,),
    )

    # Pillar 92: certauto (failed run, rolled-back push, missing sha256 signed bundle)
    db.ex(
        "INSERT INTO certauto_runs(org_id, asset_id, kind, host, port, level, verdict, status, who, ts) VALUES (1, 1, 'panos', '192.0.2.50', 443, 'l3', 'FAIL', 'failed', 'svc-ops', ?)",
        (now.isoformat(),),
    )
    db.ex(
        "INSERT INTO certauto_pushes(org_id, asset_id, cert_id, kind, object_name, sha256, status, rolled_back_by, ts) VALUES (1, 1, 1, 'panos', 'mmit-srv', '', 'rolled_back', 'svc-ops', ?)",
        (now.isoformat(),),
    )
    db.ex(
        "INSERT INTO certauto_signed(cert_id, org_id, profile_id, method, chain_pem, sha256, who, ts) VALUES (1, 1, 1, 'internal', 'PEM', '', 'svc-ops', ?)",
        (now.isoformat(),),
    )

    # Pillar 93: container_agent (privileged + root workload, open critical finding, stale check-in)
    db.ex(
        "INSERT INTO container_workloads(tenant_id, cluster_name, namespace, container_name, runtime, state, privileged, run_as_root, last_seen, updated_at) VALUES (1, 'prod-k8s', 'default', 'web-01', 'containerd', 'running', 1, 1, ?, ?)",
        (old_48h, old_48h),
    )
    db.ex(
        "INSERT INTO container_findings(tenant_id, workload_id, rule_id, severity, title, remediation, status, detected_at) VALUES (1, 1, 'CIS-5.4', 'critical', 'Privileged container', 'Drop privileged', 'open', ?)",
        (now.isoformat(),),
    )
    db.ex(
        "INSERT INTO container_checkins(tenant_id, cluster_name, runtime, workloads_count, findings_count, remote_ip, ts) VALUES (1, 'prod-k8s', 'containerd', 1, 1, '192.0.2.60', ?)",
        (old_48h,),
    )

    # Pillar 94: dcimx (alerting + error + stale PDU)
    db.ex(
        "INSERT INTO dcim_pdu_poll(pdu_id, ip, vendor, enabled, last_poll, last_w, error, alert_level) VALUES (1, '192.0.2.70', 'apc', 1, ?, 4200.0, 'SNMP timeout', 2)",
        (old_48h,),
    )

    # Pillar 95: enterprise_connectors (failed falcon, stale cloud, failed ansible, contained host)
    db.ex(
        "INSERT INTO falcon_connectors(org_id, enabled, last_sync_at, last_status, last_message) VALUES (1, 1, ?, 'error', 'auth expired')",
        (now.isoformat(),),
    )
    db.ex(
        "INSERT INTO cloud_inv_connectors(org_id, provider, label, enabled, last_sync_at, last_status) VALUES (1, 'aws', 'prod-aws', 1, ?, 'ok')",
        (old_72h,),
    )
    db.ex(
        "INSERT INTO ansible_runner_runs(org_id, playbook, status, rc, actor, started_at, finished_at) VALUES (1, 'harden.yml', 'failed', 2, 'svc-ops', ?, ?)",
        (now.isoformat(), now.isoformat()),
    )
    db.ex(
        "INSERT INTO falcon_hosts(org_id, device_id, hostname, containment_status, spotlight_vulns, synced_at) VALUES (1, 'dev-1', 'srv-app-01', 'contained', 15, ?)",
        (now.isoformat(),),
    )

    r91 = auditlog.audit_audit_log_chain(top_n=10)
    assert r91["summary"]["unsigned_anchors"] == 1
    assert r91["summary"]["missing_hash_anchors"] == 1
    assert r91["summary"]["stale_chain"] is True
    assert r91["score"] < 50

    r92 = certauto.audit_cert_auto_lifecycle(top_n=10)
    assert r92["summary"]["failed_runs"] == 1
    assert r92["summary"]["failed_or_rolled_back_pushes"] == 1
    assert r92["summary"]["missing_sha256_bundles"] == 1
    assert r92["score"] < 70

    r93 = container_agent.audit_container_workload_security(top_n=10)
    assert r93["summary"]["privileged_workloads"] == 1
    assert r93["summary"]["root_workloads"] == 1
    assert r93["summary"]["open_high_critical_findings"] == 1
    assert r93["summary"]["stale_checkins"] == 1
    assert r93["score"] < 60

    r94 = dcimx.audit_dcim_pdu_telemetry(top_n=10)
    assert r94["summary"]["alerting_pdus"] == 1
    assert r94["summary"]["error_pdus"] == 1
    assert r94["summary"]["stale_pdus"] == 1
    assert r94["score"] < 60

    r95 = entconn.audit_enterprise_connector_health(top_n=10)
    assert r95["summary"]["failed_connectors"] == 1
    assert r95["summary"]["stale_connectors"] == 1
    assert r95["summary"]["failed_ansible_runs"] == 1
    assert r95["summary"]["edr_flagged_hosts"] == 1
    assert r95["score"] < 60

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) == 95
    for k in (
        "audit_log_chain",
        "cert_auto_lifecycle",
        "container_workload_security",
        "dcim_pdu_telemetry",
        "enterprise_connector_health",
    ):
        assert k in keys

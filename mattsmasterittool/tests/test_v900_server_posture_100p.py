"""Tests for 100-Pillar Enterprise Server Posture Milestone (Pillars 96-100)."""
from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit100.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.p4.awsposture as awsp
    import app.p4.cloudposture as cloudp
    import app.p4.evidencepkg as evpkg
    import app.p4.integrations_hub as inthub
    import app.p4.monv2 as monv2
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (awsp, cloudp, evpkg, inthub, monv2, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (awsp, cloudp, evpkg, inthub, monv2, grc)


def test_100_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (awsp, cloudp, evpkg, inthub, monv2, grc) = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    old_20d = (now - timedelta(days=20)).isoformat()
    old_100d = (now - timedelta(days=100)).isoformat()
    old_10d = (now - timedelta(days=10)).isoformat()

    # Pillar 96: awsposture
    db.ex(
        "INSERT INTO aws_posture_runs(target_id, org_id, account_id, region, status, critical_failed, high_failed, error, finished_at) VALUES (1, 1, '111122223333', 'us-east-1', 'failed', 1, 2, 'AccessDenied', ?)",
        (old_20d,),
    )
    db.ex(
        "INSERT INTO aws_posture_findings(run_id, target_id, org_id, service, check_id, title, resource_id, status, severity, checked_at) VALUES (1, 1, 1, 's3', 'S3-01', 'Public bucket', 'arn:aws:s3:::demo', 'fail', 'critical', ?)",
        (old_20d,),
    )

    # Pillar 97: cloudposture
    db.ex(
        "INSERT INTO cloud_posture_runs(target_id, org_id, provider, scope_id, status, critical_failed, high_failed, error, finished_at) VALUES (1, 1, 'azure', 'sub-1', 'error', 1, 1, 'TokenExpired', ?)",
        (old_20d,),
    )
    db.ex(
        "INSERT INTO cloud_posture_findings(run_id, target_id, org_id, provider, service, check_id, title, resource_id, status, severity, checked_at) VALUES (1, 1, 1, 'azure', 'storage', 'AZ-01', 'TLS 1.0 enabled', 'st-01', 'fail', 'high', ?)",
        (old_20d,),
    )

    # Pillar 98: evidencepkg
    db.ex(
        "INSERT INTO evidence_packages(org_id, system_id, requester, ts, fname, sha256, manifest_sha256, size, files) VALUES (1, 1, 'svc-ops', ?, 'pkg-q1.zip', '', '', 0, 0)",
        (old_100d,),
    )

    # Pillar 99: integrations_hub
    db.ex(
        "INSERT INTO integrations_hub_checks(org_id, connector_key, connector_name, health_state, enabled, ok, http_status, message, tested_by, tested_at) VALUES (1, 'splunk', 'Splunk SIEM', 'error', 1, 0, 503, 'unreachable', 'svc-ops', ?)",
        (old_10d,),
    )

    # Pillar 100: monv2
    db.ex(
        "INSERT INTO mon_thresholds(org_id, asset_id, metric, warn, crit, enabled, who, ts) VALUES (1, 1, 'cpu_pct', 95.0, 80.0, 0, 'svc-ops', ?)",
        (now.isoformat(),),
    )
    db.ex(
        "INSERT INTO maint_windows(org_id, name, start, end, enabled, reason, who, ts) VALUES (1, 'Patching', ?, ?, 1, '', 'svc-ops', ?)",
        (now.isoformat(), now.isoformat(), now.isoformat()),
    )
    db.ex(
        "INSERT INTO alert_suppressions(ts, org_id, asset_id, kind, severity, message, reason, window_id) VALUES (?, 1, 1, 'host_down', 'critical', 'muted', '', NULL)",
        (now.isoformat(),),
    )

    r96 = awsp.audit_aws_posture_hygiene(top_n=10)
    assert r96["summary"]["failed_runs"] == 1
    assert r96["summary"]["open_high_critical_findings"] == 1
    assert r96["summary"]["stale_scan"] is True
    assert r96["score"] < 60

    r97 = cloudp.audit_multicloud_posture_hygiene(top_n=10)
    assert r97["summary"]["failed_runs"] == 1
    assert r97["summary"]["open_high_critical_findings"] == 1
    assert r97["summary"]["stale_scan"] is True
    assert r97["score"] < 60

    r98 = evpkg.audit_evidence_package_custody(top_n=10)
    assert r98["summary"]["missing_sha256"] == 1
    assert r98["summary"]["missing_manifest_sha256"] == 1
    assert r98["summary"]["empty_packages"] == 1
    assert r98["summary"]["stale_packages"] is True
    assert r98["score"] < 50

    r99 = inthub.audit_integrations_hub_health(top_n=10)
    assert r99["summary"]["failed_checks"] == 1
    assert r99["summary"]["stale_checks"] == 1
    assert r99["score"] <= 70

    r100 = monv2.audit_monitoring_suppression_hygiene(top_n=10)
    assert r100["summary"]["invalid_thresholds"] == 1
    assert r100["summary"]["disabled_thresholds"] == 1
    assert r100["summary"]["unreasoned_maint_windows"] == 1
    assert r100["summary"]["unjustified_suppressions"] == 1
    assert r100["score"] <= 60

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) == 100
    for k in (
        "aws_posture_hygiene",
        "multicloud_posture_hygiene",
        "evidence_package_custody",
        "integrations_hub_health",
        "monitoring_suppression_hygiene",
    ):
        assert k in keys

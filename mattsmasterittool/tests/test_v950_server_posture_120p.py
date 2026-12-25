"""Tests for 120-Pillar Enterprise Server Posture Milestone (Pillars 116-120)."""
from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit120.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.p4.apiwrite as apiwrite
    import app.p4.assetprop as assetprop
    import app.p4.cmppack as cmppack
    import app.p4.ipamx as ipamx
    import app.p4.qol as qol
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (apiwrite, assetprop, cmppack, ipamx, qol, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (apiwrite, assetprop, cmppack, ipamx, qol, grc)


def test_120_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (apiwrite, assetprop, cmppack, ipamx, qol, grc) = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    old_start = (now - timedelta(hours=10)).isoformat()

    # Pillar 116: apiwrite
    db.ex("INSERT INTO api_write_toggles(org_id, scope, enabled, updated_by, updated_ts) VALUES (1, 'admin:write', 1, '', ?)", (now.isoformat(),))

    # Pillar 117: assetprop
    db.ex("INSERT INTO asset_property(asset_id, property_tag, custodian, disposition, last_inventory) VALUES (1, '', '', 'active', '2020-01-01')", ())

    # Pillar 118: cmppack
    db.ex("INSERT INTO cmp_poam(org_id, poam_key, title, owner, scheduled_completion, status) VALUES (1, 'POAM-01', 'Patch Legacy TLS', '', '2020-01-01', 'Open')", ())
    db.ex("INSERT INTO cmp_dr_plans(org_id, name, rto_min, rpo_min, review_days, last_reviewed) VALUES (1, 'Core DB DR', 60, 15, 365, '2020-01-01')", ())

    # Pillar 119: ipamx
    db.ex("INSERT INTO ipam_dhcp_scopes(subnet_id, start_ip, end_ip, server, name) VALUES (1, '192.0.2.100', '192.0.2.200', '', 'Lab-DHCP')", ())
    db.ex("INSERT INTO ipam_dns_audit(ip_id, fqdn, a_result, ptr_result, status, checked) VALUES (1, 'srv01.example.test', '192.0.2.10', 'mismatch', 'mismatch', ?)", (now.isoformat(),))

    # Pillar 120: qol
    db.ex("INSERT INTO activity_jobs(kind, title, status, started, finished, detail) VALUES ('backup', 'Nightly Backup', 'failed', ?, ?, 'exit 1')", (old_start, now.isoformat()))
    db.ex("INSERT INTO activity_jobs(kind, title, status, started, finished, detail) VALUES ('scan', 'Compliance Scan', 'running', ?, '', 'stuck')", (old_start,))

    r116 = apiwrite.audit_api_write_toggle_hygiene(top_n=10)
    assert r116["summary"]["high_risk_write_toggles"] == 1
    assert r116["summary"]["unattributed_write_toggles"] == 1
    assert r116["score"] <= 65

    r117 = assetprop.audit_asset_property_custody(top_n=10)
    assert r117["summary"]["missing_property_tag"] == 1
    assert r117["summary"]["missing_custodian"] == 1
    assert r117["summary"]["overdue_inventory"] == 1
    assert r117["score"] <= 65

    r118 = cmppack.audit_poam_dr_plan_currency(top_n=10)
    assert r118["summary"]["overdue_poams"] == 1
    assert r118["summary"]["unowned_poams"] == 1
    assert r118["summary"]["overdue_dr_plans"] == 1
    assert r118["score"] <= 60

    r119 = ipamx.audit_ipam_dhcp_dns_hygiene(top_n=10)
    assert r119["summary"]["scopes_missing_server"] == 1
    assert r119["summary"]["dns_audit_failures"] == 1
    assert r119["score"] <= 70

    r120 = qol.audit_background_job_reliability(top_n=10)
    assert r120["summary"]["failed_jobs"] == 1
    assert r120["summary"]["stuck_running_jobs"] == 1
    assert r120["score"] <= 70

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) >= 120
    for k in (
        "api_write_toggle_hygiene",
        "asset_property_custody",
        "poam_dr_plan_currency",
        "ipam_dhcp_dns_hygiene",
        "background_job_reliability",
    ):
        assert k in keys

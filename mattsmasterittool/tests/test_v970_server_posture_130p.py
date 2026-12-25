"""Tests for 130-Pillar Enterprise Server Posture Milestone (Pillars 126-130)."""
from __future__ import annotations

import importlib
from datetime import datetime, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit130.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.p4.ctrlclass as ctrlclass
    import app.p4.itential as itential
    import app.p4.junos_netconf as junos_netconf
    import app.p4.mir as mir
    import app.p4.siteinfo as siteinfo
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (ctrlclass, itential, junos_netconf, mir, siteinfo, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (ctrlclass, itential, junos_netconf, mir, siteinfo, grc)


def test_130_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (ctrlclass, itential, junos_netconf, mir, siteinfo, grc) = _boot(tmp_path, monkeypatch)
    now_iso = datetime.now(timezone.utc).isoformat()

    # Pillar 126: ctrlclass
    db.ex("INSERT INTO control_class(framework_key, ctrl_id, class, basis, state, source, reason, set_by) VALUES ('nist80053', 'AC-2', 'A', 'manual', 'none', 'seed', '', '')", ())

    # Pillar 127: itential
    db.ex("INSERT INTO itential_configs(org_id, enabled, base_url) VALUES (1, 1, 'http://192.0.2.80')", ())
    db.ex("INSERT INTO itential_runs(org_id, direction, trigger_type, status, http_code, ts) VALUES (1, 'outbound', 'change', 'failed', 500, ?)", (now_iso,))

    # Pillar 128: junos_netconf
    db.ex("INSERT INTO junos_hardening_runs(org_id, asset_id, mode, status, backup_id) VALUES (1, 1, 'apply', 'failed', NULL)", ())
    db.ex("INSERT INTO junos_pki_certs(org_id, asset_id, kind, cert_id, days_left, status) VALUES (1, 1, 'local', 'cert-01', 10, 'expiring')", ())

    # Pillar 129: mir
    db.ex("INSERT INTO mirs(title, status, ticket_id, last_version) VALUES ('Core Storage Outage', 'Open', NULL, '')", ())
    db.ex("INSERT INTO mir_versions(mir_id, label, result) VALUES (1, 'v1', 'failed: smtp error')", ())

    # Pillar 130: siteinfo
    db.ex("INSERT INTO legal_acks(username, ts, version, ip) VALUES ('svc-ops', '2020-01-01T00:00:00+00:00', '1.0', '')", ())

    r126 = ctrlclass.audit_control_classification_hygiene(top_n=10)
    assert r126["summary"]["unmapped_controls"] == 1
    assert r126["summary"]["missing_reason"] == 1
    assert r126["summary"]["unattributed_controls"] == 1
    assert r126["score"] <= 65

    r127 = itential.audit_automation_orchestration_hygiene(top_n=10)
    assert r127["summary"]["insecure_http_configs"] == 1
    assert r127["summary"]["failed_runs"] == 1
    assert r127["score"] <= 60

    r128 = junos_netconf.audit_netconf_hardening_backup(top_n=10)
    assert r128["summary"]["failed_runs"] == 1
    assert r128["summary"]["apply_without_backup"] == 1
    assert r128["summary"]["expiring_pki_certs"] == 1
    assert r128["score"] <= 55

    r129 = mir.audit_mir_version_custody(top_n=10)
    assert r129["summary"]["missing_ticket"] == 1
    assert r129["summary"]["unversioned_open_mirs"] == 1
    assert r129["summary"]["failed_dispatches"] == 1
    assert r129["score"] <= 60

    r130 = siteinfo.audit_legal_ack_compliance(top_n=10)
    assert r130["summary"]["stale_acks"] == 1
    assert r130["summary"]["missing_ip_acks"] == 1
    assert r130["score"] <= 75

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) >= 130
    for k in (
        "control_classification_hygiene",
        "automation_orchestration_hygiene",
        "netconf_hardening_backup",
        "mir_version_custody",
        "legal_ack_compliance",
    ):
        assert k in keys

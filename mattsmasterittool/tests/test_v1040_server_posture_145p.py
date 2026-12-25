"""Tests for 145-Pillar Enterprise Server Posture Milestone (Pillars 141-145)."""
from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit145.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.main  # noqa: F401
    import app.p4.fim as fim
    import app.p4.hostfw as hostfw
    import app.p4.pam as pam
    import app.p4.patching as patching
    import app.p4.harden as harden
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (fim, hostfw, pam, patching, harden, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (fim, hostfw, pam, patching, harden, grc)


def test_145_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (fim, hostfw, pam, patching, harden, grc) = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    past_iso = (now - timedelta(hours=4)).isoformat()

    db.ex("INSERT INTO fim_hosts(name, os, files, silent_alerted) VALUES ('srv-01', 'linux', 0, 1)", ())
    db.ex("INSERT INTO fim_events(ts, host_id, path, change, critical, status) VALUES (?, 1, '/etc/sudoers', 'modified', 1, 'open')", (now.isoformat(),))
    db.ex("INSERT INTO host_fw_hosts(asset_id, mode, backend, drift) VALUES (1, 'monitor_only', 'nftables', 1)", ())
    db.ex("INSERT INTO host_fw_rules(asset_id, direction, action, protocol, port, remote_cidr, status) VALUES (1, 'inbound', 'allow', 'tcp', '22', '0.0.0.0/0', 'applied')", ())
    db.ex("INSERT INTO pam_checkouts(cred_id, who, reason, ticket_id, out_ts, due_ts, status) VALUES (1, 'svc-ops', '', NULL, ?, ?, 'Active')", (past_iso, past_iso))
    db.ex("INSERT INTO asset_patch_status(asset_id, os_name, pending_total, pending_security, reboot_required) VALUES (1, 'Ubuntu 24.04', 5, 3, 1)", ())
    db.ex("INSERT INTO patch_jobs(asset_id, kind, status, exit_code) VALUES (1, 'security', 'Failed', 1)", ())
    db.ex("INSERT INTO harden_runs(asset_id, vendor, mode, action, snapshot, status, change_id) VALUES (1, 'rocky9', 'apply', 'cis', '', 'failed', NULL)", ())

    r141 = fim.audit_fim_baseline_tamper(top_n=10)
    assert r141["summary"]["open_critical_events"] == 1
    assert r141["summary"]["silent_hosts"] == 1
    assert r141["summary"]["unbaselined_hosts"] == 1
    assert r141["score"] <= 55

    r142 = hostfw.audit_host_firewall_governance(top_n=10)
    assert r142["summary"]["drifted_hosts"] == 1
    assert r142["summary"]["monitor_only_hosts"] == 1
    assert r142["summary"]["wide_open_inbound_rules"] == 1
    assert r142["score"] <= 60

    r143 = pam.audit_pam_checkout_hygiene(top_n=10)
    assert r143["summary"]["overdue_checkouts"] == 1
    assert r143["summary"]["missing_ticket_checkouts"] == 1
    assert r143["summary"]["missing_reason_checkouts"] == 1
    assert r143["score"] <= 55

    r144 = patching.audit_server_patching_fleet(top_n=10)
    assert r144["summary"]["assets_pending_security"] == 1
    assert r144["summary"]["assets_reboot_required"] == 1
    assert r144["summary"]["failed_patch_jobs"] == 1
    assert r144["score"] <= 60

    r145 = harden.audit_os_hardening_run(top_n=10)
    assert r145["summary"]["failed_runs"] == 1
    assert r145["summary"]["apply_missing_snapshot"] == 1
    assert r145["summary"]["apply_missing_change_id"] == 1
    assert r145["score"] <= 60

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) == 145
    for k in (
        "fim_baseline_tamper",
        "host_firewall_governance",
        "pam_checkout_hygiene",
        "server_patching_fleet",
        "os_hardening_run",
    ):
        assert k in keys

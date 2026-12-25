"""Tests for 140-Pillar Enterprise Server Posture Milestone (Pillars 136-140)."""
from __future__ import annotations

import importlib
import json
from datetime import datetime, timedelta, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit140.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.main  # noqa: F401
    import app.p4.fortigate_upgrade as fortigate_upgrade
    import app.p4.fwrules as fwrules
    import app.p4.passkeys as passkeys
    import app.p4.people as people
    import app.p4.onboard as onboard
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (fortigate_upgrade, fwrules, passkeys, people, onboard, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (fortigate_upgrade, fwrules, passkeys, people, onboard, grc)


def test_140_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (fortigate_upgrade, fwrules, passkeys, people, onboard, grc) = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    stale_iso = (now - timedelta(days=14)).isoformat()

    db.ex("INSERT INTO fortigate_patch_exec(plan_id, target_version, status, tls_verify, preflight_json) VALUES (1, '7.4.5', 'failed', 0, '{}')", ())
    db.ex("INSERT INTO fw_analyses(asset_id, fmt, nrules, findings, hits_source) VALUES (1, 'panos', 0, ?, '')", (json.dumps([{"severity": "high", "title": "any-any"}]),))
    db.ex("INSERT INTO webauthn_creds(user_id, cred_id, public_key, aaguid, blocked, backup_eligible) VALUES (1, 'cred-1', 'pk-1', '', 1, 1)", ())
    db.ex("INSERT INTO people(full_name, status, it_offboard_ticket_id) VALUES ('Alex Example', 'terminated', NULL)", ())
    db.ex("INSERT INTO teams(name, lead_person_id, active) VALUES ('Platform Ops', NULL, 1)", ())
    db.ex("INSERT INTO customer_setup(actor, step, org_name, updated) VALUES ('svc-ops', 'admin', 'Example Org', ?)", (stale_iso,))
    db.ex("INSERT INTO org_assign_batches(org_id, actor, note, dry_run, undone) VALUES (1, 'svc-ops', '', 0, 0)", ())

    r136 = fortigate_upgrade.audit_fortigate_upgrade_exec(top_n=10)
    assert r136["summary"]["tls_verify_disabled"] == 1
    assert r136["summary"]["failed_executions"] == 1
    assert r136["summary"]["missing_preflight"] == 1
    assert r136["score"] <= 55

    r137 = fwrules.audit_fw_rulebase_analysis(top_n=10)
    assert r137["summary"]["high_risk_analyses"] == 1
    assert r137["summary"]["empty_parse_analyses"] == 1
    assert r137["summary"]["missing_hit_counts"] == 1
    assert r137["score"] <= 65

    r138 = passkeys.audit_passkey_credential_integrity(top_n=10)
    assert r138["summary"]["blocked_passkeys"] == 1
    assert r138["summary"]["backup_eligible_passkeys"] == 1
    assert r138["summary"]["missing_aaguid_passkeys"] == 1
    assert r138["score"] <= 65

    r139 = people.audit_people_team_ownership(top_n=10)
    assert r139["summary"]["missing_offboard_ticket"] == 1
    assert r139["summary"]["teams_missing_lead"] >= 1
    assert r139["score"] <= 65

    r140 = onboard.audit_tenant_onboarding_hygiene(top_n=10)
    assert r140["summary"]["stalled_onboarding_wizards"] == 1
    assert r140["summary"]["unnoted_live_batches"] == 1
    assert r140["score"] <= 70

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) >= 140
    for k in (
        "fortigate_upgrade_exec",
        "fw_rulebase_analysis",
        "passkey_credential_integrity",
        "people_team_ownership",
        "tenant_onboarding_hygiene",
    ):
        assert k in keys

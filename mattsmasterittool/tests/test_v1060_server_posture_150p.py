"""Tests for 150-Pillar Enterprise Server Posture Milestone (Pillars 146-150)."""
from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit150.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.main  # noqa: F401
    import app.p4.dcim as dcim
    import app.p4.evidence as evidence
    import app.p4.itsm as itsm
    import app.p4.kb as kb
    import app.p4.lifecycle as lifecycle
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (dcim, evidence, itsm, kb, lifecycle, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (dcim, evidence, itsm, kb, lifecycle, grc)


def test_150_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (dcim, evidence, itsm, kb, lifecycle, grc) = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    stale_iso = (now - timedelta(days=240)).isoformat()
    past_ymd = (now - timedelta(days=30)).strftime("%Y-%m-%d")

    db.ex("INSERT INTO dcim_racks(name, u_height, power_kw) VALUES ('R01', 42, 5.0)", ())
    db.ex("INSERT INTO dcim_pdus(rack_id, name, feed, measured_w) VALUES (1, 'PDU-A', 'A', 4500.0)", ())
    db.ex("INSERT INTO dcim_mounts(rack_id, asset_id, label, u_start, u_size) VALUES (1, NULL, 'Unlinked Switch', 1, 1)", ())
    db.ex("INSERT INTO evidence_events(artifact_id, ts, who, kind, detail, prev_hash, hash) VALUES (1, ?, 'svc-ops', 'verify_failed', 'hash mismatch', '00', 'ff')", (now.isoformat(),))
    db.ex("INSERT INTO control_eval(framework_key, ctrl_id, ts, method, result, state) VALUES ('nist', 'AC-2', ?, 'rule', 'fail', 'final')", (now.isoformat(),))
    db.ex("INSERT INTO control_eval(framework_key, ctrl_id, ts, method, result, state) VALUES ('nist', 'AU-9', ?, 'rule', 'needs_evidence', 'proposed')", (now.isoformat(),))
    db.ex("INSERT INTO services(name, owner_group, owner_user, status) VALUES ('Core Auth', '', '', 'Degraded')", ())
    db.ex("INSERT INTO sla_policies(name, priority, response_min, resolve_min) VALUES ('BrokenSLA', 'P1', 0, 0)", ())
    db.ex("INSERT INTO kb_articles(title, kind, status, owner_group, updated) VALUES ('DR Failover Runbook', 'Runbook', 'Published', '', ?)", (stale_iso,))
    db.ex("INSERT INTO kb_runs(article_id, done, total) VALUES (1, 2, 5)", ())
    db.ex("INSERT INTO asset_lifecycle(asset_id, scope, field, date, vendor_term) VALUES (1, 'os', 'eos', ?, 'End of Support')", (past_ymd,))
    db.ex("INSERT INTO lifecycle_flags(asset_id, field, old_date, new_date, seen) VALUES (1, 'eos', '2027-01-01', ?, 0)", (past_ymd,))
    db.ex("INSERT INTO lifecycle_previews(asset_id, payload, status) VALUES (1, '{}', 'pending')", ())

    r146 = dcim.audit_dcim_rack_power_capacity(top_n=10)
    assert r146["summary"]["overloaded_racks"] == 1
    assert r146["summary"]["single_feed_racks"] == 1
    assert r146["summary"]["unlinked_mounts"] == 1
    assert r146["score"] <= 60

    r147 = evidence.audit_evidence_chain_eval(top_n=10)
    assert r147["summary"]["verify_failed_events"] == 1
    assert r147["summary"]["failing_final_evals"] == 1
    assert r147["summary"]["needs_evidence_evals"] == 1
    assert r147["score"] <= 50

    r148 = itsm.audit_itsm_service_sla_governance(top_n=10)
    assert r148["summary"]["degraded_services"] == 1
    assert r148["summary"]["unowned_services"] == 1
    assert r148["summary"]["incomplete_sla_policies"] == 1
    assert r148["score"] <= 55

    r149 = kb.audit_kb_runbook_currency(top_n=10)
    assert r149["summary"]["stale_published_articles"] == 1
    assert r149["summary"]["unowned_published_articles"] == 1
    assert r149["summary"]["incomplete_runbook_runs"] == 1
    assert r149["score"] <= 60

    r150 = lifecycle.audit_asset_lifecycle_eos(top_n=10)
    assert r150["summary"]["past_due_eos_eol"] == 1
    assert r150["summary"]["unseen_lifecycle_flags"] == 1
    assert r150["summary"]["pending_previews"] == 1
    assert r150["score"] <= 55

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) >= 150
    for k in (
        "dcim_rack_power_capacity",
        "evidence_chain_eval",
        "itsm_service_sla_governance",
        "kb_runbook_currency",
        "asset_lifecycle_eos",
    ):
        assert k in keys

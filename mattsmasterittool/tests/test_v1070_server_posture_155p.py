"""Tests for 155-Pillar Enterprise Server Posture Milestone (Pillars 151-155)."""
from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone


def _boot(tmp_path, monkeypatch):
    monkeypatch.setenv("ITOPS_DB", str(tmp_path / "mmit155.db"))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")
    import app.db as db
    import app.main  # noqa: F401
    import app.p4.cloud_posture as cloud_posture
    import app.p4.catfulfill as catfulfill
    import app.p4.custdir as custdir
    import app.p4.execdash as execdash
    import app.p4.milestones as milestones
    import app.p4.grc as grc

    importlib.reload(db)
    db.init()
    for mod in (cloud_posture, catfulfill, custdir, execdash, milestones, grc):
        importlib.reload(mod)
        if hasattr(mod, "init"):
            mod.init()
    return db, (cloud_posture, catfulfill, custdir, execdash, milestones, grc)


def test_155_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, (cloud_posture, catfulfill, custdir, execdash, milestones, grc) = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    stale_iso = (now - timedelta(days=150)).isoformat()
    past_ymd = (now - timedelta(days=15)).strftime("%Y-%m-%d")

    # Pillar 151: cloud_posture
    db.ex("INSERT INTO cloud_inv_posture_runs(org_id, critical_failed, high_failed, failed, evidence_artifact_id, evaluated_at) VALUES (1, 2, 3, 5, NULL, ?)", (now.isoformat(),))
    db.ex("INSERT INTO cloud_inv_posture_findings(org_id, run_id, provider, resource_id, resource_type, rule_id, domain, severity, status, evaluated_at) VALUES (1, 1, 'aws', 's3-1', 'bucket', 'R1', 'storage', 'critical', 'fail', ?)", (now.isoformat(),))

    # Pillar 152: catfulfill
    db.ex("INSERT INTO catalog_fulfillments(org_id, catalog_id, item_key, requested_mode, status, change_id, error) VALUES (1, 1, 'vm-deploy', 'auto', 'failed', NULL, 'timeout')", ())
    db.ex("INSERT INTO change_org_policy(org_id, require_customer_approval) VALUES (1, 0)", ())

    # Pillar 153: custdir
    db.ex("INSERT INTO customer_contacts(org_id, name, email, phone, active) VALUES (1, 'Jordan Example', '', '', 1)", ())
    db.ex("INSERT INTO charge_codes(org_id, code, end_date, status) VALUES (1, 'CC-2025', ?, 'active')", (past_ymd,))

    # Pillar 154: execdash
    db.ex("INSERT INTO exec_board_packs(org_id, quarter, title, payload_json, sha256, created_by, created_ts) VALUES (1, 'Q1', 'Board Deck', '{}', 'short', 'svc-ops', ?)", (stale_iso,))

    # Pillar 155: milestones
    db.ex("INSERT OR REPLACE INTO ms_schedules(kind, enabled, offsets) VALUES ('cert_expiry', 0, '30,7')", ())
    db.ex("INSERT INTO ms_notices(kind, obj_id, due_date, milestone, label, state) VALUES ('cert_expiry', 1, ?, '7d', 'TLS Cert', 'pending')", (past_ymd,))
    db.ex("INSERT INTO ms_digests(org_id, day, state, items, sent_ts) VALUES (1, ?, 'claimed', 2, '')", (past_ymd,))

    r151 = cloud_posture.audit_cloud_inventory_posture(top_n=10)
    assert r151["summary"]["runs_with_critical_fail"] == 1
    assert r151["summary"]["runs_with_high_fail"] == 1
    assert r151["summary"]["runs_missing_evidence"] == 1
    assert r151["score"] <= 55

    r152 = catfulfill.audit_catalog_fulfillment_governance(top_n=10)
    assert r152["summary"]["failed_fulfillments"] == 1
    assert r152["summary"]["missing_change_id"] == 1
    assert r152["summary"]["orgs_without_customer_approval"] == 1
    assert r152["score"] <= 60

    r153 = custdir.audit_customer_directory_chargecode(top_n=10)
    assert r153["summary"]["unreachable_contacts"] == 1
    assert r153["summary"]["expired_active_charge_codes"] == 1
    assert r153["score"] <= 70

    r154 = execdash.audit_exec_board_pack_custody(top_n=10)
    assert r154["summary"]["invalid_sha256_packs"] == 1
    assert r154["summary"]["stale_board_packs"] == 1
    assert r154["score"] <= 65

    r155 = milestones.audit_milestone_notice_delivery(top_n=10)
    assert r155["summary"]["disabled_schedules"] >= 1
    assert r155["summary"]["overdue_pending_notices"] == 1
    assert r155["summary"]["unsent_or_failed_digests"] == 1
    assert r155["score"] <= 60

    rollup = grc.audit_enterprise_server_posture(top_n=10)
    keys = {p["key"] for p in rollup["pillars"]}
    assert len(keys) == 155
    for k in (
        "cloud_inventory_posture",
        "catalog_fulfillment_governance",
        "customer_directory_chargecode",
        "exec_board_pack_custody",
        "milestone_notice_delivery",
    ):
        assert k in keys

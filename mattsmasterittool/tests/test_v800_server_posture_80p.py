"""Unit tests for the 80-Pillar Enterprise Server Posture Milestone (Pillars 76-80)."""
from __future__ import annotations

import importlib
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_v800.db"
    monkeypatch.setenv("ITOPS_DB", str(db_file))
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")

    import app.db as db
    importlib.reload(db)
    db.init()

    mods = [
        "app.p4.aieval",
        "app.p4.catfulfill_server",
        "app.p4.snmptraps",
        "app.p4.chgctl",
        "app.p4.cisrollup",
        "app.p4.grc",
    ]
    loaded = {}
    for m in mods:
        mod = importlib.import_module(m)
        if hasattr(mod, "init"):
            mod.init()
        loaded[m] = mod
    return db, loaded


def test_80_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, mods = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    old_ts = (now - timedelta(days=45)).isoformat()
    past_day = (now - timedelta(days=10)).date().isoformat()

    # Pillar 76 fixtures
    db.ex(
        "INSERT INTO ai_runs(ts, model, state) VALUES (?, 'eval-v1', 'rejected_citations')",
        (now.isoformat(),),
    )
    db.ex(
        "INSERT INTO ai_golden_runs(family, ts, model, cases, agree, citation_fail, pass, who) VALUES ('nist', ?, 'eval-v1', 10, 6, 2, 0, 'svc-ops')",
        (old_ts,),
    )

    # Pillar 77 fixtures
    db.ex(
        "INSERT INTO catfulfill_dns_zones(org_id, provider, scope, zone, verified) VALUES (1, 'internal', 'corp', 'lab.example.test', 0)",
        (),
    )
    db.ex(
        "INSERT INTO catfulfill_ca_profiles(org_id, name, kind, endpoint, enabled) VALUES (1, 'legacy-ca', 'acme', 'http://192.0.2.50', 1)",
        (),
    )
    db.ex(
        "INSERT INTO catfulfill_pqc_ca(org_id, name, host, use_https, ca_dir, verify_tls) VALUES (1, 'pqc-ca', '192.0.2.51', 1, '/opt/ca', 0)",
        (),
    )
    db.ex(
        "INSERT INTO catfulfill_access_grants(org_id, username, system, role, until, granted_by) VALUES (1, 'svc-ops', 'db-prod', 'admin', ?, 'svc-ops')",
        (past_day,),
    )

    # Pillar 78 fixtures
    db.ex(
        "INSERT INTO snmp_traps(ts, src_ip, version, sec_level, outcome) VALUES (?, '192.0.2.60', 'v2c', '', 'ok')",
        (now.isoformat(),),
    )
    db.ex(
        "INSERT INTO snmp_traps(ts, src_ip, version, sec_level, outcome) VALUES (?, '192.0.2.61', 'v3', 'noAuthNoPriv', 'ok')",
        (now.isoformat(),),
    )
    db.ex(
        "INSERT INTO snmp_trap_drops(day, src_ip, reason, n, first_ts, last_ts) VALUES (?, '192.0.2.62', 'bad_usm', 60, ?, ?)",
        (now.date().isoformat(), now.isoformat(), now.isoformat()),
    )

    # Pillar 79 fixtures
    db.ex(
        "INSERT INTO change_models(name, backout, test_plan, status, created_by, approved_by, review_due) VALUES ('Fast Patch', '', '', 'Approved', 'svc-ops', 'svc-ops', ?)",
        (past_day,),
    )
    db.ex(
        "INSERT INTO change_incidents(change_id, ticket_id, who, ts) VALUES (10, 20, 'svc-ops', ?)",
        (now.isoformat(),),
    )

    # Pillar 80 fixtures
    db.ex(
        "INSERT INTO cis_controls_catalog(safeguard, control_no, ig1, ig2, ig3, title, source) VALUES ('1.1', 1, 1, 1, 1, 'Asset Inventory', 'cis')",
        (),
    )
    db.ex(
        "INSERT INTO cis_controls_catalog(safeguard, control_no, ig1, ig2, ig3, title, source) VALUES ('1.2', 1, 1, 1, 1, 'Unauthorized Assets', 'cis')",
        (),
    )
    db.ex(
        "INSERT INTO cis_rollup_runs(org_id, ig, scope, ts, who, summary) VALUES (1, 'IG1', 'all', ?, 'svc-ops', '{}')",
        (old_ts,),
    )

    app = FastAPI()
    for m in mods.values():
        app.include_router(m.router)

    fake_tok = {"org_id": 1, "scopes": ["compliance:read"], "user": "svc-ops"}
    with patch("app.p4.tenancy.api_auth", return_value=fake_tok):
        client = TestClient(app)

        r76 = client.get("/api/v1/compliance/ai-eval-guardrails-audit")
        assert r76.status_code == 200
        d76 = r76.json()
        assert d76["summary"]["rejected_runs"] == 1
        assert d76["summary"]["failed_golden_runs"] == 1
        assert client.get("/api/v1/compliance/ai-eval-guardrails-audit?format=md").status_code == 200

        r77 = client.get("/api/v1/compliance/server-catalog-provisioning-audit")
        assert r77.status_code == 200
        d77 = r77.json()
        assert d77["summary"]["unverified_zones"] == 1
        assert d77["summary"]["expired_grants"] == 1
        assert d77["summary"]["sod_violations"] == 1
        assert client.get("/api/v1/compliance/server-catalog-provisioning-audit?format=md").status_code == 200

        r78 = client.get("/api/v1/compliance/snmp-trap-security-audit")
        assert r78.status_code == 200
        d78 = r78.json()
        assert d78["summary"]["legacy_v1_v2c_sources"] == 1
        assert d78["summary"]["weak_v3_sources"] == 1
        assert d78["summary"]["total_drops"] == 60
        assert client.get("/api/v1/compliance/snmp-trap-security-audit?format=md").status_code == 200

        r79 = client.get("/api/v1/compliance/change-freeze-cab-audit")
        assert r79.status_code == 200
        d79 = r79.json()
        assert d79["summary"]["incomplete_models"] == 1
        assert d79["summary"]["sod_violations"] >= 1
        assert d79["summary"]["change_caused_incidents"] == 1
        assert client.get("/api/v1/compliance/change-freeze-cab-audit?format=md").status_code == 200

        r80 = client.get("/api/v1/compliance/cis-controls-rollup-audit")
        assert r80.status_code == 200
        d80 = r80.json()
        assert d80["summary"]["ig1_unmapped"] == 2
        assert d80["summary"]["rollup_stale"] is True
        assert client.get("/api/v1/compliance/cis-controls-rollup-audit?format=md").status_code == 200

        idx = mods["app.p4.grc"].audit_enterprise_server_posture(top_n=10)
        assert len(idx["pillars"]) == 80
        pillar_keys = {p["key"] for p in idx["pillars"]}
        for key in (
            "ai_model_eval_guardrails",
            "server_catalog_provisioning",
            "snmp_trap_ingestion_security",
            "change_freeze_cab_discipline",
            "cis_controls_v8_rollup",
        ):
            assert key in pillar_keys

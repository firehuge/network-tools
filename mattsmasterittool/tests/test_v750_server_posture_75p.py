"""Unit tests for the 75-Pillar Enterprise Server Posture Milestone (Pillars 71-75)."""
from __future__ import annotations

import importlib
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient


def _boot(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_v750.db"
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
        "app.p4.agent_telemetry",
        "app.p4.servicenow",
        "app.p4.supplychain",
        "app.p4.statuspage",
        "app.p4.cfgexport",
        "app.p4.grc",
    ]
    loaded = {}
    for m in mods:
        mod = importlib.import_module(m)
        if hasattr(mod, "init"):
            mod.init()
        loaded[m] = mod
    return db, loaded


def test_75_pillar_server_posture_milestone(tmp_path, monkeypatch):
    db, mods = _boot(tmp_path, monkeypatch)
    now = datetime.now(timezone.utc)
    old_ts = (now - timedelta(days=45)).isoformat()
    past_day = (now - timedelta(days=10)).date().isoformat()

    # Pillar 71 fixtures
    db.ex(
        "INSERT INTO agent_hygiene(org_id, asset_id, kind, principal, detail, severity, collected_ts) VALUES (1, 101, 'sudoers', 'svc-ops', 'nopasswd all', 'critical', ?)",
        (now.isoformat(),),
    )
    db.ex(
        "INSERT INTO agent_local_certs(org_id, asset_id, path, subject, not_after, days_left, collected_ts) VALUES (1, 101, '/etc/ssl/host.pem', 'CN=host.example.test', ?, -3, ?)",
        (past_day, now.isoformat()),
    )
    db.ex(
        "INSERT INTO agent_sbom_snapshots(org_id, asset_id, pkg_manager, pkg_count, collected_ts) VALUES (1, 101, 'apt', 420, ?)",
        (old_ts,),
    )
    db.ex("CREATE TABLE IF NOT EXISTS asset_eol_status (id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER, asset_id INTEGER NOT NULL UNIQUE, asset_name TEXT NOT NULL DEFAULT '', os_version TEXT NOT NULL DEFAULT '', product TEXT NOT NULL DEFAULT '', cycle TEXT NOT NULL DEFAULT '', eol_date TEXT NOT NULL DEFAULT '', days_to_eol INTEGER, status TEXT NOT NULL DEFAULT 'unknown', latest_version TEXT NOT NULL DEFAULT '', checked_at TEXT NOT NULL DEFAULT '')", ())
    db.ex(
        "INSERT INTO asset_eol_status(org_id, asset_id, asset_name, product, cycle, status, days_to_eol, checked_at) VALUES (1, 101, 'srv-101', 'ubuntu', '18.04', 'eol', -100, ?)",
        (now.isoformat(),),
    )

    # Pillar 72 fixtures
    db.ex(
        "INSERT INTO sn_connections(scope_key, org_id, enabled, instance_url, auth_type, secret_enc) VALUES ('org-1', 1, 1, 'http://192.0.2.10', 'basic', '')",
        (),
    )
    db.ex(
        "INSERT INTO sn_links(conn_id, org_id, kind, local_id, number, last_error) VALUES (1, 1, 'incident', 99, 'INC0001', 'HTTP 401')",
        (),
    )
    db.ex(
        "INSERT INTO sn_log(ts, conn_id, org_id, who, action, ok, status, message) VALUES (?, 1, 1, 'svc-ops', 'sync', 0, 401, 'unauthorized')",
        (now.isoformat(),),
    )

    # Pillar 73 fixtures
    db.ex(
        "INSERT INTO sc_reviews(org_id, vendor_id, score, rating, next_due) VALUES (1, 7, 25, 'prohibited', ?)",
        (past_day,),
    )
    db.ex(
        "INSERT INTO sc_artifacts(org_id, vendor_id, kind, product, filename, sha256, hits, expires) VALUES (1, 7, 'sbom', 'fw-img', 'sbom.json', '', ?, ?)",
        (json.dumps(["NDAA-889"]), past_day),
    )
    db.ex(
        "INSERT INTO sc_waivers(org_id, subject, rule, expires, status, requested_by, decided_by) VALUES (1, 'legacy-cam', 'NDAA-889', ?, 'Approved', 'svc-ops', 'svc-ops')",
        (past_day,),
    )

    # Pillar 74 fixtures
    db.ex(
        "INSERT INTO sp_components(name, grp, status, org_id, public) VALUES ('Core API', 'Platform', 'Major Outage', 1, 1)",
        (),
    )
    db.ex(
        "INSERT INTO sp_incidents(title, kind, impact, status, created, resolved, who, org_id, public) VALUES ('API Latency', 'incident', 'major', 'investigating', ?, '', 'svc-ops', 1, 1)",
        (old_ts,),
    )
    db.ex(
        "INSERT INTO sp_upstream_providers(org_id, provider_key, provider_name, indicator, active_incidents, checked_at) VALUES (1, 'dns-up', 'Upstream DNS', 'major', 2, ?)",
        (now.isoformat(),),
    )

    # Pillar 75 fixtures
    db.ex(
        "INSERT INTO cfg_export_dests(label, kind, enabled, tls_mode, tls_verify, host_fp) VALUES ('offsite-ftp', 'ftp', 1, 'none', 0, '')",
        (),
    )
    db.ex(
        "INSERT INTO cfg_export_runs(dest_id, dest_label, status, errors, finished, error_summary) VALUES (1, 'offsite-ftp', 'error', 2, ?, 'auth failed')",
        (now.isoformat(),),
    )

    app = FastAPI()
    for m in mods.values():
        app.include_router(m.router)

    fake_tok = {"org_id": 1, "scopes": ["compliance:read"], "user": "svc-ops"}
    with patch("app.p4.tenancy.api_auth", return_value=fake_tok):
        client = TestClient(app)

        r71 = client.get("/api/v1/compliance/agent-telemetry-hygiene-audit")
        assert r71.status_code == 200
        d71 = r71.json()
        assert d71["summary"]["expired_certs"] == 1
        assert d71["summary"]["stale_sboms"] == 1
        assert d71["summary"]["eol_hosts"] == 1
        assert client.get("/api/v1/compliance/agent-telemetry-hygiene-audit?format=md").status_code == 200

        r72 = client.get("/api/v1/compliance/servicenow-sync-audit")
        assert r72.status_code == 200
        d72 = r72.json()
        assert d72["summary"]["errored_links"] == 1
        assert d72["summary"]["recent_log_failures"] == 1
        assert client.get("/api/v1/compliance/servicenow-sync-audit?format=md").status_code == 200

        r73 = client.get("/api/v1/compliance/supply-chain-ndaa-taa-audit")
        assert r73.status_code == 200
        d73 = r73.json()
        assert d73["summary"]["prohibited_artifact_hits"] == 1
        assert d73["summary"]["expired_waivers"] == 1
        assert d73["summary"]["sod_violations"] == 1
        assert client.get("/api/v1/compliance/supply-chain-ndaa-taa-audit?format=md").status_code == 200

        r74 = client.get("/api/v1/compliance/statuspage-sla-comms-audit")
        assert r74.status_code == 200
        d74 = r74.json()
        assert d74["summary"]["degraded_components"] == 1
        assert d74["summary"]["open_incidents"] == 1
        assert d74["summary"]["impacted_upstreams"] == 1
        assert client.get("/api/v1/compliance/statuspage-sla-comms-audit?format=md").status_code == 200

        r75 = client.get("/api/v1/compliance/config-export-hygiene-audit")
        assert r75.status_code == 200
        d75 = r75.json()
        assert d75["summary"]["recent_failed_runs"] == 1
        assert d75["summary"]["findings_count"] >= 4
        assert client.get("/api/v1/compliance/config-export-hygiene-audit?format=md").status_code == 200

        # Unified 75-pillar Enterprise Server Posture Index
        idx = mods["app.p4.grc"].audit_enterprise_server_posture(top_n=10)
        assert len(idx["pillars"]) >= 75
        pillar_keys = {p["key"] for p in idx["pillars"]}
        for key in (
            "agent_telemetry_hygiene",
            "servicenow_cmdb_itsm_sync",
            "supply_chain_ndaa_taa",
            "statuspage_sla_incident_comms",
            "config_export_backup_hygiene",
        ):
            assert key in pillar_keys

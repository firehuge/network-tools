"""Tests for 530-Pillar Server / 630 Combined Posture Milestone (Pillars 521-530)."""
import sqlite3
from fastapi.testclient import TestClient

from app import db
from app.main import app
from app.p4 import grc, tenancy


def _setup(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_530p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    db.init()
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    return TestClient(app)


def test_v1930_server_posture_530p_healthy_and_findings(tmp_path, monkeypatch):
    client = _setup(tmp_path, monkeypatch)

    with sqlite3.connect(db.DB_PATH) as con:
        con.execute("INSERT INTO cis_rollup_runs(org_id, ig, scope, ts, who, summary) VALUES (?,?,?,?,?,?)", (1, "IG2", "all", "2026-12-25", "svc-ops", '{"score":95}'))
        con.execute("INSERT INTO cisco_devices(conn_id, remote_id, asset_id, serial, name, present, updated) VALUES (?,?,?,?,?,?,?)", (1, "cat-01", 10, "SN-530-OK", "cat9300-01", 1, "2026-12-25"))
        con.execute("INSERT INTO class_seed_load(file, sha256, rows, matched, unmatched, who, ts) VALUES (?,?,?,?,?,?,?)", ("seed.csv", "sha-seed-1", 10, 10, 0, "svc-ops", "2026-12-25"))
        con.execute("INSERT INTO cloud_inv_resources(org_id, provider, account_or_project, region, resource_type, resource_id, name, state, tags_json, synced_at) VALUES (?,?,?,?,?,?,?,?,?,?)", (1, "aws", "acct-1001", "us-east-1", "ec2", "i-530ok", "app-01", "running", '{"env":"prod"}', "2026-12-25"))
        con.execute("INSERT INTO cmdb_facts(asset_id, source, k, v, ts) VALUES (?,?,?,?,?)", (10, "agent", "os_version", "24.04", "2026-12-25"))
        con.execute("INSERT INTO cmdb_field_src(asset_id, field, value, source, ts) VALUES (?,?,?,?,?)", (10, "hostname", "srv-01", "agent", "2026-12-25"))
        con.execute("INSERT INTO cmmc_catalog(req_id, objective, text, method, imported_by, ts) VALUES (?,?,?,?,?,?)", ("AC.L2-3.1.1", "OBJ-530-OK", "Limit system access.", "Examine", "svc-ops", "2026-12-25"))
        con.execute("INSERT INTO cmmc_objectives(assessment_id, req_id, objective, text, result, evidence_ids, assessed_by, ts) VALUES (?,?,?,?,?,?,?,?)", (1, "AC.L2-3.1.1", "OBJ-530-OK", "Limit access", "met", "[101]", "svc-ops", "2026-12-25"))
        con.execute("INSERT INTO cmp_audit_dates(org_id, title, due_date, kind, who, ts) VALUES (?,?,?,?,?,?)", (1, "Annual SOC 2 Audit", "2027-03-01", "Audit", "svc-ops", "2026-12-25"))
        con.execute("INSERT INTO cmp_cdrl_log(cdrl_id, ts, who, action, detail) VALUES (?,?,?,?,?)", (1, "2026-12-25", "svc-ops", "submitted", "Monthly status report delivered"))

    endpoints = [
        ("/api/v1/compliance/server-cis-rollup-runs-audit", "server_cis_rollup_runs"),
        ("/api/v1/compliance/server-cisco-devices-audit", "server_cisco_devices"),
        ("/api/v1/compliance/server-class-seed-load-audit", "server_class_seed_load"),
        ("/api/v1/compliance/server-cloud-inv-resources-audit", "server_cloud_inv_resources"),
        ("/api/v1/compliance/server-cmdb-facts-audit", "server_cmdb_facts"),
        ("/api/v1/compliance/server-cmdb-field-src-audit", "server_cmdb_field_src"),
        ("/api/v1/compliance/server-cmmc-catalog-audit", "server_cmmc_catalog"),
        ("/api/v1/compliance/server-cmmc-objectives-audit", "server_cmmc_objectives"),
        ("/api/v1/compliance/server-cmp-audit-dates-audit", "server_cmp_audit_dates"),
        ("/api/v1/compliance/server-cmp-cdrl-log-audit", "server_cmp_cdrl_log"),
    ]

    for url, pillar in endpoints:
        r = client.get(url)
        assert r.status_code == 200, url
        body = r.json()
        assert body["pillar"] == pillar
        assert body["status"] == "pass", f"{pillar}: {body}"
        assert body["score"] == 100
        assert body["summary"]["findings_count"] == 0
        rmd = client.get(f"{url}?format=md")
        assert rmd.status_code == 200
        assert "Audit" in rmd.text

    rollup = grc.audit_enterprise_server_posture()
    assert len(rollup["pillars"]) >= 530

    with sqlite3.connect(db.DB_PATH) as con:
        con.execute("INSERT INTO cis_rollup_runs(org_id, ig, scope, ts, who, summary) VALUES (?,?,?,?,?,?)", (1, "", "all", "2026-12-25", "", ""))
        con.execute("INSERT INTO cisco_devices(conn_id, remote_id, asset_id, serial, name, present, updated) VALUES (?,?,?,?,?,?,?)", (1, "cat-bad", 0, "", "cat-bad", 1, ""))
        con.execute("INSERT INTO class_seed_load(file, sha256, rows, matched, unmatched, who, ts) VALUES (?,?,?,?,?,?,?)", ("bad.csv", "", 10, 8, 2, "", "2026-12-25"))
        con.execute("INSERT INTO cloud_inv_resources(org_id, provider, account_or_project, region, resource_type, resource_id, name, state, tags_json, synced_at) VALUES (?,?,?,?,?,?,?,?,?,?)", (1, "aws", "", "", "ec2", "i-bad", "bad", "running", "{}", "2026-12-25"))
        con.execute("INSERT INTO cmdb_facts(asset_id, source, k, v, ts) VALUES (?,?,?,?,?)", (0, "", "", "v", "2026-12-25"))
        con.execute("INSERT INTO cmdb_field_src(asset_id, field, value, source, ts) VALUES (?,?,?,?,?)", (0, "hostname", "bad", "", ""))
        con.execute("INSERT INTO cmmc_catalog(req_id, objective, text, method, imported_by, ts) VALUES (?,?,?,?,?,?)", ("", "OBJ-BAD", "", "Examine", "", "2026-12-25"))
        con.execute("INSERT INTO cmmc_objectives(assessment_id, req_id, objective, text, result, evidence_ids, assessed_by, ts) VALUES (?,?,?,?,?,?,?,?)", (2, "AC.L2-3.1.1", "OBJ-BAD", "x", "met", "[]", "", "2026-12-25"))
        con.execute("INSERT INTO cmp_audit_dates(org_id, title, due_date, kind, who, ts) VALUES (?,?,?,?,?,?)", (1, "", "", "Audit", "", "2026-12-25"))
        con.execute("INSERT INTO cmp_cdrl_log(cdrl_id, ts, who, action, detail) VALUES (?,?,?,?,?)", (0, "2026-12-25", "", "", ""))

    for url, pillar in endpoints:
        r = client.get(url)
        assert r.status_code == 200
        body = r.json()
        assert body["status"] in ("warn", "fail"), f"{pillar} should flag findings: {body}"
        assert body["score"] < 100
        assert body["summary"]["findings_count"] >= 1
        for f in body["findings"]:
            assert f["code"] and f["resource"] and f["detail"]

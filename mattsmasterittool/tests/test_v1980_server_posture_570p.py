"""Tests for Enterprise Server Posture 570-Pillar Milestone (Pillars 561-570)."""
import sqlite3
from fastapi.testclient import TestClient
from app import db
from app.main import app
from app.p4 import grc, tenancy


def test_v1980_server_posture_570p_milestone(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_570p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO ec_person(username, us_person_enc, authorization_enc, updated_by, ts) VALUES ('svc-ops', '', '', '', '')")
        con.execute("INSERT INTO eol_import_runs(org_id, source, product_count, entry_count, sha256, actor, created_at) VALUES (1, 'upload', 0, 0, '', '', '2026-01-01')")
        for _ in range(3):
            con.execute("INSERT INTO esign_fail(username, ts) VALUES ('svc-ops', '')")
        con.execute("INSERT INTO evidence_vault_links(org_id, artifact_id, framework_key, control_id, assessment_ref, linked_by, linked_ts) VALUES (1, 1, '', '', '', '', '')")
        con.execute("INSERT INTO exec_roi_scenarios(org_id, name, assets_count, hourly_rate, categories_json, summary_json, created_by, created_ts) VALUES (1, 'Base', 0, 0, '{}', '{}', '', '2026-01-01')")
        con.execute("INSERT INTO exec_tile_prefs(username, org_id, persona, tile_key, pinned, hidden, updated_ts) VALUES ('svc-ops', 1, 'ciso', 'risk', 1, 1, '')")
        con.execute("INSERT INTO fedramp_marketplace(name_norm, name, package_id, impact_level, status, imported_by, ts) VALUES ('cloud-a', 'Cloud A', '', '', '', '', '')")
        con.execute("INSERT INTO fin_attachments(request_id, subject_kind, subject_id, filename, sha256, size, uploaded_by, ts) VALUES (1, 'po', 1, 'inv.pdf', '', 0, '', '')")
        con.execute("INSERT INTO fin_budget_lines(fy, cost_center, category, amount, owner, org_id) VALUES (1999, '', 'it', -50, '', 1)")
        con.execute("INSERT INTO fin_events(kind, ref_id, ts, actor, action, detail) VALUES ('po', 1, '', '', '', '')")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-ec-person-audit", "EC_PERSON_NO_US_STATUS"),
            ("/api/v1/compliance/server-eol-import-runs-audit", "EOL_IMPORT_NO_SHA256"),
            ("/api/v1/compliance/server-esign-fail-audit", "ESIGN_FAIL_BURST"),
            ("/api/v1/compliance/server-evidence-vault-links-audit", "EVIDENCE_LINK_NO_CONTROL"),
            ("/api/v1/compliance/server-exec-roi-scenarios-audit", "ROI_SCENARIO_INVALID_PARAMS"),
            ("/api/v1/compliance/server-exec-tile-prefs-audit", "EXEC_TILE_PINNED_AND_HIDDEN"),
            ("/api/v1/compliance/server-fedramp-marketplace-audit", "FEDRAMP_NO_PACKAGE_ID"),
            ("/api/v1/compliance/server-fin-attachments-audit", "FIN_ATTACH_NO_SHA256"),
            ("/api/v1/compliance/server-fin-budget-lines-audit", "FIN_BUDGET_INVALID_FY"),
            ("/api/v1/compliance/server-fin-events-audit", "FIN_EVENT_NO_ACTOR"),
        ]
        for path, expected_code in endpoints:
            r = client.get(path)
            assert r.status_code == 200, f"{path}: {r.status_code}"
            body = r.json()
            codes = {f["code"] for f in body["findings"]}
            assert expected_code in codes, f"{path}: missing {expected_code} in {codes}"
            assert body["summary"]["findings_count"] == len(body["findings"])
            rmd = client.get(path + "?format=md")
            assert rmd.status_code == 200
            assert "text/markdown" in rmd.headers.get("content-type", "")

        rdata = grc.audit_enterprise_server_posture()
        assert rdata["summary"]["pillars_total"] >= 570

"""Tests for Enterprise Server Posture 550-Pillar Milestone (Pillars 541-550)."""
import sqlite3
from fastapi.testclient import TestClient
from app import db
from app.main import app
from app.p4 import grc, tenancy


def test_v1960_server_posture_550p_milestone(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_550p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO crosswalk_org_settings(org_id, kind, pack_key, enabled, updated_by, updated_ts) VALUES (1, 'pack', 'fed', 1, '', '')")
        con.execute("INSERT INTO csf_elements(id, kind, parent, title, text, csf_version, source) VALUES ('GV.OC-99', 'subcategory', '', '', '', '2.0', '')")
        con.execute("INSERT INTO csf_import(fname, sha256, kind, rows, who, ts) VALUES ('csf.json', '', 'csf', 0, '', '')")
        con.execute("INSERT INTO csf_profile(org_id, csf_id, current_state, target_state, tier, updated_by, updated_ts) VALUES (1, 'GV.OC-01', '', '', '', '', '')")
        con.execute("INSERT INTO csf_xref(csf_id, ref_doc, ref_id, rel, source_sha) VALUES ('GV.OC-01', '800-53', 'AC-1', '', '')")
        con.execute("INSERT INTO csl_entries(name, name_norm, source, etype) VALUES ('', '', '', 'entity')")
        con.execute('INSERT INTO csl_screenings(org_id, subject_kind, subject_id, name, ts, "by", hit_count, csl_ts) VALUES (1, ?, 1, ?, ?, ?, 2, ?)', ("vendor", "Test Vendor", "", "", ""))
        con.execute("INSERT INTO custom_reports(org_id, name, base_entity, columns_json, visibility, allowed_roles_json, created_by, created_at, updated_at) VALUES (1, 'R1', 'assets', '[]', 'roles', '[]', '', '2026-01-01', '2026-01-01')")
        con.execute("INSERT INTO customer_contact_roles(contact_id, role_id, is_primary) VALUES (999, 888, 1)")
        con.execute("INSERT INTO customer_contacts(org_id, name, email, phone, active, updated_by, updated_ts) VALUES (1, 'Ops Lead', '', '', 1, '', '')")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-crosswalk-org-settings-audit", "CROSSWALK_ORG_NO_ATTRIB"),
            ("/api/v1/compliance/server-csf-elements-audit", "CSF_ELEMENT_NO_PARENT"),
            ("/api/v1/compliance/server-csf-import-audit", "CSF_IMPORT_NO_SHA256"),
            ("/api/v1/compliance/server-csf-profile-audit", "CSF_PROFILE_INCOMPLETE_STATE"),
            ("/api/v1/compliance/server-csf-xref-audit", "CSF_XREF_NO_REL"),
            ("/api/v1/compliance/server-csl-entries-audit", "CSL_ENTRY_NO_NAME"),
            ("/api/v1/compliance/server-csl-screenings-audit", "CSL_SCREENING_HIT"),
            ("/api/v1/compliance/server-custom-reports-audit", "CUSTOM_REPORT_NO_COLUMNS"),
            ("/api/v1/compliance/server-customer-contact-roles-audit", "CONTACT_ROLE_ORPHAN_CONTACT"),
            ("/api/v1/compliance/server-customer-contacts-audit", "CUSTOMER_CONTACT_NO_REACH"),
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
        assert rdata["summary"]["pillars_total"] >= 550

"""Tests for Enterprise Server Posture 560-Pillar Milestone (Pillars 551-560)."""
import sqlite3
from fastapi.testclient import TestClient
from app import db
from app.main import app
from app.p4 import grc, tenancy


def test_v1970_server_posture_560p_milestone(tmp_path, monkeypatch):
    db_file = tmp_path / "mmit_560p.db"
    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})
    db.init()
    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO customer_setup(actor, step, org_id, org_name, admin_username) VALUES ('svc-ops', 'name', NULL, 'New Tenant', '')")
        con.execute("INSERT INTO cve_cpes(cve_id, vendor, product, version) VALUES ('', '', '', '')")
        con.execute("INSERT INTO dcim_cables(a_mount, a_port, b_mount, b_port, label, length_m) VALUES (NULL, '', NULL, '', '', -1)")
        con.execute("INSERT INTO dcim_circuits(room_id, panel, name, volts, amps) VALUES (NULL, '', 'CKT-1', 0, 0)")
        con.execute("INSERT INTO dcim_models(manufacturer, model, u_size, power_w) VALUES ('', '', 0, -5)")
        con.execute("INSERT INTO dcim_mounts(rack_id, asset_id, label, kind, u_start, u_size) VALUES (NULL, NULL, 'srv-1', 'device', 0, 0)")
        con.execute("INSERT INTO dcim_pdu_readings(pdu_id, ts, w) VALUES (NULL, '', -10)")
        con.execute("INSERT INTO dcim_rooms(site_id, name, cooling_kw) VALUES (NULL, '', 0)")
        con.execute("INSERT INTO dcim_rows(room_id, name) VALUES (NULL, '')")
        con.execute("INSERT INTO dcim_sites(name, address, org_id) VALUES ('DC-East', '', NULL)")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-customer-setup-audit", "CUSTOMER_SETUP_INCOMPLETE"),
            ("/api/v1/compliance/server-cve-cpes-audit", "CVE_CPE_NO_CVE_ID"),
            ("/api/v1/compliance/server-dcim-cables-audit", "DCIM_CABLE_UNTERMINATED"),
            ("/api/v1/compliance/server-dcim-circuits-audit", "DCIM_CIRCUIT_NO_ROOM"),
            ("/api/v1/compliance/server-dcim-models-audit", "DCIM_MODEL_NO_IDENTITY"),
            ("/api/v1/compliance/server-dcim-mounts-audit", "DCIM_MOUNT_NO_RACK"),
            ("/api/v1/compliance/server-dcim-pdu-readings-audit", "DCIM_PDU_NO_ID"),
            ("/api/v1/compliance/server-dcim-rooms-audit", "DCIM_ROOM_NO_SITE"),
            ("/api/v1/compliance/server-dcim-rows-audit", "DCIM_ROW_NO_ROOM"),
            ("/api/v1/compliance/server-dcim-sites-audit", "DCIM_SITE_NO_ADDRESS"),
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
        assert rdata["summary"]["pillars_total"] >= 560

"""Tests for 620-Pillar Enterprise Server Posture Milestone (Pillars 611-620)."""
import os
import sqlite3
from fastapi.testclient import TestClient


def test_v2050_server_posture_620p_endpoints_and_rollup(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_620p.db"
    from app import db
    from app.main import app
    from app.p4 import tenancy

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO net_intel_ipinfo_cache(ip, org, country, checked_at) VALUES ('198.51.100.10', '', '', '')")
        con.execute("INSERT INTO net_intel_peeringdb_cache(asn, name, ix_count, fac_count, checked_at) VALUES (0, '', -1, -1, '')")
        con.execute("INSERT INTO net_intel_rdap_cache(ip, handle, name, cidrs_json, checked_at) VALUES ('198.51.100.20', '', '', '{bad', '')")
        con.execute("INSERT INTO net_intel_urlscan_cache(domain, total_hits, recent_scans_json, checked_at) VALUES ('example.invalid', -5, '{bad', '')")
        con.execute("INSERT INTO network_patch_audit(plan_id, ts, who, action) VALUES (0, '', '', '')")
        con.execute("INSERT INTO network_patch_group_members(group_id, asset_id) VALUES (0, 0)")
        con.execute("INSERT INTO network_patch_managers(asset_id, manager_asset_id, who, ts) VALUES (42, 42, '', '')")
        con.execute("INSERT INTO note_history(note_id, old, who, ts) VALUES (0, 'prev', '', '')")
        con.execute("INSERT INTO ocr_expectations(key, label, mode, terms, required, set_by, ts) VALUES ('k1', '', 'all', '', 1, '', '')")
        con.execute("INSERT INTO ocr_support(subject_kind, subject_ref, ts, who, inputs_sha256, verdict) VALUES ('doc', 'ref1', '', '', '', '')")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-net-intel-ipinfo-cache-audit", "server_net_intel_ipinfo_cache"),
            ("/api/v1/compliance/server-net-intel-peeringdb-cache-audit", "server_net_intel_peeringdb_cache"),
            ("/api/v1/compliance/server-net-intel-rdap-cache-audit", "server_net_intel_rdap_cache"),
            ("/api/v1/compliance/server-net-intel-urlscan-cache-audit", "server_net_intel_urlscan_cache"),
            ("/api/v1/compliance/server-network-patch-audit-audit", "server_network_patch_audit"),
            ("/api/v1/compliance/server-network-patch-group-members-audit", "server_network_patch_group_members"),
            ("/api/v1/compliance/server-network-patch-managers-audit", "server_network_patch_managers"),
            ("/api/v1/compliance/server-note-history-audit", "server_note_history"),
            ("/api/v1/compliance/server-ocr-expectations-audit", "server_ocr_expectations"),
            ("/api/v1/compliance/server-ocr-support-audit", "server_ocr_support"),
        ]
        for ep, pillar in endpoints:
            r = client.get(ep)
            assert r.status_code == 200, f"{ep} failed: {r.text}"
            body = r.json()
            assert body["pillar"] == pillar
            assert body["summary"]["findings_count"] >= 1
            assert len(body["findings"]) >= 1
            rmd = client.get(ep + "?format=md")
            assert rmd.status_code == 200
            assert "#" in rmd.text

        from app.p4 import grc
        rollup = grc.audit_enterprise_server_posture()
        assert rollup["summary"]["pillars_total"] >= 620

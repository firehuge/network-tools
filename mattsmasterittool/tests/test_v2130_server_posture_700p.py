"""Tests for 700-Pillar / 800-Combined Enterprise Server Posture Landmark Milestone (Pillars 681-700)."""
import os
import sqlite3
from fastapi.testclient import TestClient


def test_v2130_server_posture_700p_landmark_endpoints_and_rollup(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_700p.db"
    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO sam_products(name, publisher, prohibited) VALUES ('OldApp', '', 1)")
        con.execute("INSERT INTO sam_users(product_id, username) VALUES (0, '')")
        con.execute("INSERT INTO saved_views(page, name, owner, shared) VALUES ('', '', '', 1)")
        con.execute("INSERT INTO sbom_comps(doc_id, name, version, purl, license, vulns) VALUES (1, 'libx', '1.0', '', '', ?)", ('["CVE-2026-0001"]',))
        con.execute("INSERT INTO sbom_docs(product, version, fmt, uploaded, who) VALUES ('', '1.0', '', '', '')")
        con.execute("INSERT INTO sc_artifacts(product, sha256, hits) VALUES ('App1', '', ?)", ('["hit1"]',))
        con.execute("INSERT INTO sc_prohibited(name, clause, by, ts) VALUES ('', '', '', '')")
        con.execute("INSERT INTO sc_reviews(vendor_id, score, rating, reviewer, next_due) VALUES (1, 40, 'high', '', '')")
        con.execute("INSERT INTO sc_taa(country_norm, country) VALUES ('', '')")
        con.execute("INSERT INTO sc_waivers(subject, rule, reason, expires, status, decided_by) VALUES ('S1', 'R1', '', '', 'approved', '')")
        con.execute("INSERT INTO scan_jobs(name, targets, status, who) VALUES ('J1', '', 'failed', '')")
        con.execute("INSERT INTO scan_policies(name, types, targets, enabled, who) VALUES ('P1', '', '', 1, '')")
        con.execute("INSERT INTO service_dependencies(org_id, source_type, source_id, target_type, target_id, created_by) VALUES (1, 'service', 1, 'service', 1, '')")
        con.execute("INSERT INTO service_links(service_id, kind, ref_id, ts, who) VALUES (1, '', 0, '', '')")
        con.execute("INSERT INTO service_restart_allowlist(org_id, asset_id, service_name, allow_critical, notes, added_by, added_ts) VALUES (1, 1, 'sshd', 1, '', '', '2026-12-25')")
        con.execute("INSERT INTO service_restart_jobs(org_id, asset_id, service_name, reason, status, requested_by, requested_ts, approved_by, signature) VALUES (1, 1, 'sshd', 'patch', 'completed', 'svc-ops', '2026-12-25', '', '')")
        con.execute("INSERT INTO services(name, owner_group, owner_user, status) VALUES ('CoreAPI', '', '', 'Outage')")
        con.execute("INSERT INTO session_floor(uid, not_before) VALUES (1, 0)")
        con.execute("INSERT INTO sla_policies(name, priority, response_min, resolve_min) VALUES ('Gold', 'P1', 60, 30)")
        con.execute("INSERT INTO sn_connections(scope_key, enabled, instance_url, last_test_ok) VALUES ('org:1', 1, 'http://192.0.2.10', 0)")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-sam-products-audit", "server_sam_products"),
            ("/api/v1/compliance/server-sam-users-audit", "server_sam_users"),
            ("/api/v1/compliance/server-saved-views-audit", "server_saved_views"),
            ("/api/v1/compliance/server-sbom-comps-audit", "server_sbom_comps"),
            ("/api/v1/compliance/server-sbom-docs-audit", "server_sbom_docs"),
            ("/api/v1/compliance/server-sc-artifacts-audit", "server_sc_artifacts"),
            ("/api/v1/compliance/server-sc-prohibited-audit", "server_sc_prohibited"),
            ("/api/v1/compliance/server-sc-reviews-audit", "server_sc_reviews"),
            ("/api/v1/compliance/server-sc-taa-audit", "server_sc_taa"),
            ("/api/v1/compliance/server-sc-waivers-audit", "server_sc_waivers"),
            ("/api/v1/compliance/server-scan-jobs-audit", "server_scan_jobs"),
            ("/api/v1/compliance/server-scan-policies-audit", "server_scan_policies"),
            ("/api/v1/compliance/server-service-dependencies-audit", "server_service_dependencies"),
            ("/api/v1/compliance/server-service-links-audit", "server_service_links"),
            ("/api/v1/compliance/server-service-restart-allowlist-audit", "server_service_restart_allowlist"),
            ("/api/v1/compliance/server-service-restart-jobs-audit", "server_service_restart_jobs"),
            ("/api/v1/compliance/server-services-audit", "server_services"),
            ("/api/v1/compliance/server-session-floor-audit", "server_session_floor"),
            ("/api/v1/compliance/server-sla-policies-audit", "server_sla_policies"),
            ("/api/v1/compliance/server-sn-connections-audit", "server_sn_connections"),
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

        rollup = grc.audit_enterprise_server_posture()
        assert rollup["summary"]["pillars_total"] >= 700

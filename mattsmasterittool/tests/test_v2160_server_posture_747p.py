"""Tests for 747-Pillar / 847-Combined 100% Server Schema Coverage Landmark (Pillars 721-747)."""
import os
import sqlite3
from fastapi.testclient import TestClient


def test_v2160_server_posture_747p_full_schema_endpoints_and_rollup(tmp_path, monkeypatch):
    os.environ["ITOPS_P4"] = "1"
    os.environ["ITOPS_POLLER"] = "0"
    os.environ["ITOPS_SCANNER"] = "0"
    os.environ["ITOPS_RUNNER"] = "0"
    db_file = tmp_path / "test_747p.db"
    from app import db
    from app.main import app
    from app.p4 import tenancy, grc

    monkeypatch.setattr(db, "DB_PATH", str(db_file))
    monkeypatch.setattr(tenancy, "api_auth", lambda req, scope="": {"org_id": 1, "username": "svc-ops"})

    with TestClient(app) as client:
        con = sqlite3.connect(str(db_file))
        con.execute("INSERT INTO teams(name, lead_person_id, active) VALUES ('', NULL, 1)")
        con.execute("INSERT INTO threat_intel_providers(org_id, provider, enabled, api_key_enc, max_age_days, updated_at) VALUES (1, 'feed1', 1, '', 0, '2026-12-25')")
        con.execute("INSERT INTO ticket_attachments(ticket_id, fname, size, who) VALUES (1, 'a.bin', 0, '')")
        con.execute("INSERT INTO ticket_changes(ticket_id, change_id) VALUES (0, 0)")
        con.execute("INSERT INTO ticket_findings(ticket_id, finding_id, who, ts) VALUES (0, 0, '', '')")
        con.execute("INSERT INTO topo_links(a_asset, b_asset, proto, seen) VALUES (1, 1, '', '')")
        con.execute("INSERT INTO topo_raw(asset_id, ts, source, error) VALUES (1, '', 'lldp', 'timeout')")
        con.execute("INSERT INTO topo_src(asset_id, source, ts, error) VALUES (1, 'lldp', '', 'timeout')")
        con.execute("INSERT INTO ts_entries(username, day, hours, entered_ts, reverses_id, reason) VALUES ('svc-ops', '2026-12-25', 30.0, '2026-12-25', 1, '')")
        con.execute("INSERT INTO ts_events(kind, who, ts) VALUES ('', '', '2026-12-25')")
        con.execute("INSERT INTO ts_sheets(username, period_start, period_end, status, certified_esign_id, approved_esign_id, approver) VALUES ('svc-ops', '2026-12-01', '2026-12-15', 'Approved', NULL, NULL, '')")
        con.execute("INSERT INTO ui_prefs(username, k, v, updated) VALUES ('svc-ops', '', '1', '')")
        con.execute("INSERT INTO vendor_case_diag(case_id, filename, file_path, sha256, created_by, created_at) VALUES (1, 'd.tgz', '/tmp/d.tgz', '', '', '2026-12-25')")
        con.execute("INSERT INTO vendor_reviews(vendor_id, rating, sla_met, reviewer) VALUES (1, 1, 'no', '')")
        con.execute("INSERT INTO vrisk(vendor_id, criticality, last_assessed, next_due) VALUES (1, 3, '', '')")
        con.execute("INSERT INTO vrisk_alerted(k, ts) VALUES ('', '')")
        con.execute("INSERT INTO vrisk_org(org_id, vendor_id, criticality, last_assessed, next_due) VALUES (1, 1, 3, '', '')")
        con.execute("INSERT INTO vs_creds(name, secret_enc, port) VALUES ('c1', '', 99999)")
        con.execute("INSERT INTO vs_epss(cve, epss, ts) VALUES ('CVE-2026-0001', 1.5, 0)")
        con.execute("INSERT INTO vs_feed(vuln_id, ecosystem, name) VALUES ('', '', '')")
        con.execute("INSERT INTO vs_osvcache(ecosystem, name, version, ts) VALUES ('pypi', '', '1.0', 0)")
        con.execute("INSERT INTO vs_pkgs(target_id, name, version, ecosystem) VALUES (1, '', '', '')")
        con.execute("INSERT INTO vs_rules(product_re, cve, cvss) VALUES ('', '', 11.0)")
        con.execute("INSERT INTO war_room_events(ticket_id, ts, author, body) VALUES (1, '2026-12-25', '', '')")
        con.execute("INSERT INTO webauthn_challenges(challenge, purpose, expires_at, created_at) VALUES ('', '', 0, '2026-12-25')")
        con.execute("INSERT INTO webauthn_creds(user_id, cred_id, public_key, sign_count, blocked) VALUES (1, 'c1', '', -1, 1)")
        con.execute("INSERT INTO webauthn_handles(user_id, handle) VALUES (1, '')")
        con.commit()
        con.close()

        endpoints = [
            ("/api/v1/compliance/server-teams-audit", "server_teams"),
            ("/api/v1/compliance/server-threat-intel-providers-audit", "server_threat_intel_providers"),
            ("/api/v1/compliance/server-ticket-attachments-audit", "server_ticket_attachments"),
            ("/api/v1/compliance/server-ticket-changes-audit", "server_ticket_changes"),
            ("/api/v1/compliance/server-ticket-findings-audit", "server_ticket_findings"),
            ("/api/v1/compliance/server-topo-links-audit", "server_topo_links"),
            ("/api/v1/compliance/server-topo-raw-audit", "server_topo_raw"),
            ("/api/v1/compliance/server-topo-src-audit", "server_topo_src"),
            ("/api/v1/compliance/server-ts-entries-audit", "server_ts_entries"),
            ("/api/v1/compliance/server-ts-events-audit", "server_ts_events"),
            ("/api/v1/compliance/server-ts-sheets-audit", "server_ts_sheets"),
            ("/api/v1/compliance/server-ui-prefs-audit", "server_ui_prefs"),
            ("/api/v1/compliance/server-vendor-case-diag-audit", "server_vendor_case_diag"),
            ("/api/v1/compliance/server-vendor-reviews-audit", "server_vendor_reviews"),
            ("/api/v1/compliance/server-vrisk-audit", "server_vrisk"),
            ("/api/v1/compliance/server-vrisk-alerted-audit", "server_vrisk_alerted"),
            ("/api/v1/compliance/server-vrisk-org-audit", "server_vrisk_org"),
            ("/api/v1/compliance/server-vs-creds-audit", "server_vs_creds"),
            ("/api/v1/compliance/server-vs-epss-audit", "server_vs_epss"),
            ("/api/v1/compliance/server-vs-feed-audit", "server_vs_feed"),
            ("/api/v1/compliance/server-vs-osvcache-audit", "server_vs_osvcache"),
            ("/api/v1/compliance/server-vs-pkgs-audit", "server_vs_pkgs"),
            ("/api/v1/compliance/server-vs-rules-audit", "server_vs_rules"),
            ("/api/v1/compliance/server-war-room-events-audit", "server_war_room_events"),
            ("/api/v1/compliance/server-webauthn-challenges-audit", "server_webauthn_challenges"),
            ("/api/v1/compliance/server-webauthn-creds-audit", "server_webauthn_creds"),
            ("/api/v1/compliance/server-webauthn-handles-audit", "server_webauthn_handles"),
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
        assert rollup["summary"]["pillars_total"] >= 747

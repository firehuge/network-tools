"""Unit & API tests for 70-Pillar Enterprise Server Posture Milestone (Pillars 61-70)."""
import os
import tempfile
from unittest.mock import patch

from fastapi.testclient import TestClient

_MOCK_TOK = {"client_id": "v700-test", "org_id": 1, "allowed": [1], "scopes": ["compliance:read"]}


def test_v700_server_posture_pillars_61_to_70_and_unified_index(monkeypatch):
    with tempfile.TemporaryDirectory() as td:
        db_file = os.path.join(td, "test_v700_70p.db")
        monkeypatch.setenv("ITOPS_DB", db_file)
        monkeypatch.setenv("DATA_DIR", td)
        monkeypatch.setenv("ITOPS_POLLER", "0")
        monkeypatch.setenv("ITOPS_SCANNER", "0")
        monkeypatch.setenv("ITOPS_RUNNER", "0")
        monkeypatch.setenv("ITOPS_P4", "1")

        from app import db, main as m
        monkeypatch.setattr(db, "DB_PATH", db_file)
        db.init()
        client = TestClient(m.app)
        org_id = 1

        with patch("app.p4.tenancy.api_auth", return_value=_MOCK_TOK):
            # Pillar 61: esign_approval_integrity
            db.ex("DELETE FROM esign")
            db.ex("DELETE FROM esign_fail")
            db.ex(
                "INSERT INTO esign(ts, signer, signer_name, kind, ref, decision, meaning, comment, obj_hash, prev_hash, hash, sig) "
                "VALUES('2026-12-20T00:00:00Z','svc-ops','Ops','change','chg-1','approved','','ok','','','h1','')"
            )
            for _ in range(3):
                db.ex("INSERT INTO esign_fail(username, ts) VALUES('svc-ops', '2026-12-20T00:01:00Z')")
            r61 = client.get("/api/v1/compliance/esign-approval-audit")
            assert r61.status_code == 200
            assert {"ESIGN-UNSIGNED-OR-NO-HASH", "ESIGN-MISSING-MEANING", "ESIGN-FAILED-BURST"} <= {f["check_id"] for f in r61.json()["findings"]}
            assert client.get("/api/v1/compliance/esign-approval-audit?format=md").status_code == 200

            # Pillar 62: audit_bundle_freshness
            db.ex("DELETE FROM audit_bundle_runs")
            db.ex(
                "INSERT INTO audit_bundle_runs(org_id, bundle_id, filename, artifact_count, size_bytes, bundle_sha256, manifest_sha256, signed, signer_fingerprint, actor, created_at) "
                "VALUES(?, 'b-001', 'b.zip', 0, 0, '', '', 0, '', 'svc-ops', '2025-01-01T00:00:00Z')",
                (org_id,),
            )
            r62 = client.get("/api/v1/compliance/audit-bundle-freshness-audit")
            assert r62.status_code == 200
            assert {"ABUNDLE-MISSING-DIGEST", "ABUNDLE-UNSIGNED", "ABUNDLE-EMPTY-ARTIFACTS", "ABUNDLE-STALE-EXPORT"} <= {f["check_id"] for f in r62.json()["findings"]}

            # Pillar 63: audit_pbc_readiness
            db.ex("DELETE FROM audit_window")
            db.ex("DELETE FROM audit_pbc_item")
            db.ex("INSERT INTO audit_window(org_id, title, starts_at, ends_at, status) VALUES(?, 'FY26 SOC2', '2025-01-01T00:00:00Z', '2025-06-01T00:00:00Z', 'open')", (org_id,))
            wid = db.q("SELECT id FROM audit_window LIMIT 1")[0]["id"]
            db.ex("INSERT INTO audit_pbc_item(window_id, org_id, ref_code, title, owner_username, due_date, status, evidence_sha256) VALUES(?, ?, 'PBC-01', 'Access Review', '', '2025-05-01', 'submitted', '')", (wid, org_id))
            r63 = client.get("/api/v1/compliance/audit-pbc-readiness-audit")
            assert r63.status_code == 200
            assert {"PBC-WINDOW-EXPIRED-OPEN", "PBC-ITEM-OVERDUE", "PBC-UNHASHED-EVIDENCE", "PBC-UNASSIGNED-OWNER"} <= {f["check_id"] for f in r63.json()["findings"]}

            # Pillar 64: evidence_vault_custody
            db.ex("DELETE FROM evidence_vault_artifacts")
            db.ex("DELETE FROM class_c_captures")
            db.ex("INSERT INTO evidence_vault_artifacts(org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, ocr_status, control_id, uploaded_by, uploaded_ts) VALUES(?, 'Scan PDF', 'scan.pdf', 'application/pdf', 'pdf', 120, 'badhash', 'x/scan.pdf', 'failed', '', 'svc-ops', '2026-12-01T00:00:00Z')", (org_id,))
            db.ex("INSERT INTO class_c_captures(org_id, control_id, title, owner, next_due_ts, created_by, created_ts, updated_ts) VALUES(?, 'AC-2', 'Quarterly Check', 'svc-ops', '2025-01-01T00:00:00Z', 'svc-ops', '2024-10-01T00:00:00Z', '2024-10-01T00:00:00Z')", (org_id,))
            r64 = client.get("/api/v1/compliance/evidence-vault-custody-audit")
            assert r64.status_code == 200
            assert {"EVAULT-MISSING-SHA256", "EVAULT-OCR-FAILED", "EVAULT-ORPHAN-ARTIFACT", "EVAULT-CAPTURE-OVERDUE"} <= {f["check_id"] for f in r64.json()["findings"]}

            # Pillar 65: host_port_exposure
            db.ex("DELETE FROM host_listening_ports")
            db.ex("INSERT INTO host_listening_ports(org_id, asset_id, proto, port, bind_addr, process) VALUES(?, 101, 'tcp', 23, '0.0.0.0', 'telnetd')", (org_id,))
            db.ex("INSERT INTO host_listening_ports(org_id, asset_id, proto, port, bind_addr, process) VALUES(?, 102, 'tcp', 6379, '0.0.0.0', '')", (org_id,))
            r65 = client.get("/api/v1/compliance/host-port-exposure-audit")
            assert r65.status_code == 200
            assert {"EXP-LEGACY-CLEARTEXT-PORT", "EXP-WILDCARD-DB-OR-MGMT", "EXP-UNKNOWN-PROCESS"} <= {f["check_id"] for f in r65.json()["findings"]}

            # Pillar 66: cert_ct_radar_hygiene
            db.ex("DELETE FROM cert_ct_discoveries")
            db.ex("DELETE FROM cert_renewal_milestones")
            db.ex("INSERT INTO cert_ct_discoveries(org_id, domain, cert_sha256, common_name, issuer, not_after, tracked_in_cmdb, discovered_at) VALUES(?, 'example.com', ?, 'shadow.example.com', 'TestCA', '2025-01-01T00:00:00Z', 0, '2026-12-01T00:00:00Z')", (org_id, "a" * 64))
            db.ex("INSERT INTO cert_renewal_milestones(org_id, cert_key, cert_name, device_name, status, target_date, owner, updated_at) VALUES(?, 'k1', 'api.example.com', 'srv-01', 'planned', '2025-02-01', '', '2026-12-01T00:00:00Z')", (org_id,))
            r66 = client.get("/api/v1/compliance/cert-ct-radar-audit")
            assert r66.status_code == 200
            assert {"CRADAR-UNTRACKED-CT-CERT", "CRADAR-CT-CERT-EXPIRED", "CRADAR-MILESTONE-OVERDUE", "CRADAR-MILESTONE-NO-OWNER"} <= {f["check_id"] for f in r66.json()["findings"]}

            # Pillar 67: agency_checklist_compliance
            db.ex("DELETE FROM agency_checklists")
            db.ex("DELETE FROM agency_checklist_items")
            db.ex("INSERT INTO agency_checklists(org_id, name, agency_label, sha256) VALUES(?, 'Agency Baseline', 'State-IT', '')", (org_id,))
            clid = db.q("SELECT id FROM agency_checklists LIMIT 1")[0]["id"]
            db.ex("INSERT INTO agency_checklist_items(checklist_id, org_id, control_id, title, severity, status) VALUES(?, ?, 'AG-1', 'FIPS Crypto', 'critical', 'open')", (clid, org_id))
            db.ex("INSERT INTO agency_checklist_items(checklist_id, org_id, control_id, title, severity, status) VALUES(?, ?, 'AG-2', 'MFA Admin', 'high', 'failed')", (clid, org_id))
            r67 = client.get("/api/v1/compliance/agency-checklist-audit")
            assert r67.status_code == 200
            assert {"AGCHK-UNHASHED-IMPORT", "AGCHK-CRITICAL-OPEN", "AGCHK-HIGH-OPEN"} <= {f["check_id"] for f in r67.json()["findings"]}

            # Pillar 68: cmdb_sync_integrity
            db.ex("DELETE FROM cmdb_sync_runs")
            db.ex("DELETE FROM cmdb_sync_results")
            db.ex("INSERT INTO cmdb_sync_runs(started, finished, status, sources, assets, errors) VALUES('2025-01-01T00:00:00Z', '2025-01-01T00:05:00Z', 'failed', 'netbox', 10, 2)")
            db.ex("INSERT INTO cmdb_sync_results(run_id, asset_id, asset_name, source, status, message) VALUES(1, 1, 'srv-01', 'netbox', 'error', 'timeout')")
            r68 = client.get("/api/v1/compliance/cmdb-sync-integrity-audit")
            assert r68.status_code == 200
            assert {"CMDB-SYNC-FAILED-RUN", "CMDB-SYNC-STALE", "CMDB-SYNC-ASSET-ERRORS"} <= {f["check_id"] for f in r68.json()["findings"]}

            # Pillar 69: chatops_itsm_delivery
            db.ex("DELETE FROM chatops_targets")
            db.ex("DELETE FROM chatops_deliveries")
            db.ex("INSERT INTO chatops_targets(org_id, provider, name, enabled, secret_enc, webhook_secret_enc) VALUES(?, 'slack', 'Ops Alerts', 1, '', '')", (org_id,))
            db.ex("INSERT INTO chatops_deliveries(org_id, target_id, provider, event_type, status, http_status) VALUES(?, 1, 'slack', 'alert', 'failed', 502)", (org_id,))
            r69 = client.get("/api/v1/compliance/chatops-itsm-delivery-audit")
            assert r69.status_code == 200
            assert {"CHATOPS-UNSIGNED-TARGET", "CHATOPS-DELIVERY-FAILURE"} <= {f["check_id"] for f in r69.json()["findings"]}

            # Pillar 70: vendor_risk_attestation
            db.ex("DELETE FROM vendor_attestations")
            db.ex("DELETE FROM vendor_risk_profiles")
            db.ex("INSERT INTO vendor_risk_profiles(org_id, vendor_name, criticality, review_cadence_days, last_reviewed_at, status, created_at, updated_at) VALUES(?, 'CloudHost', 'critical', 365, '', 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')", (org_id,))
            db.ex("INSERT INTO vendor_risk_profiles(org_id, vendor_name, criticality, review_cadence_days, last_reviewed_at, status, created_at, updated_at) VALUES(?, 'SaaSCo', 'medium', 365, '2026-12-01T00:00:00Z', 'active', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')", (org_id,))
            vid2 = db.q("SELECT id FROM vendor_risk_profiles WHERE vendor_name='SaaSCo'")[0]["id"]
            db.ex("INSERT INTO vendor_attestations(org_id, vendor_id, attestation_type, expires_date, sha256, created_at) VALUES(?, ?, 'soc2_type2', '2025-06-01', '', '2024-06-01T00:00:00Z')", (org_id, vid2))
            r70 = client.get("/api/v1/compliance/vendor-risk-attestation-audit")
            assert r70.status_code == 200
            assert {"VRISK-CRITICAL-NO-ATTEST", "VRISK-REVIEW-OVERDUE", "VRISK-ATTESTATION-EXPIRED", "VRISK-UNHASHED-ATTESTATION"} <= {f["check_id"] for f in r70.json()["findings"]}

            # Unified 70-Pillar Milestone Index
            from app.p4 import grc as _grc
            udata = _grc.audit_enterprise_server_posture()
            assert udata["summary"]["pillars_total"] == 70
            ukeys = {p["key"] for p in udata["pillars"]}
            assert {
                "esign_approval_integrity",
                "audit_bundle_freshness",
                "audit_pbc_readiness",
                "evidence_vault_custody",
                "host_port_exposure",
                "cert_ct_radar_hygiene",
                "agency_checklist_compliance",
                "cmdb_sync_integrity",
                "chatops_itsm_delivery",
                "vendor_risk_attestation",
            } <= ukeys

"""Unit & API tests for 66-Pillar Enterprise Server Posture Wave (Pillars 61-66)."""
import os
import tempfile
import unittest

from fastapi.testclient import TestClient


class TestServerPosture66Pillars(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        os.environ["ITOPS_DB"] = os.path.join(cls._tmp.name, "test_v670_66p.db")
        os.environ["DATA_DIR"] = cls._tmp.name
        os.environ["ITOPS_POLLER"] = "0"
        os.environ["ITOPS_SCANNER"] = "0"
        os.environ["ITOPS_RUNNER"] = "0"
        os.environ["ITOPS_P4"] = "1"
        from app import main as m
        from app.p4 import tenancy as ten
        cls.client = TestClient(m.app)
        cls.org_id = ten.default_org_id()
        _, raw_tok = ten.issue_token(cls.org_id, "v670-66p-test", ["compliance:read"], "svc-ops")
        cls.headers = {"Authorization": f"Bearer {raw_tok}"}

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_pillar_61_esign_approval_integrity(self):
        from app import db
        db.ex("DELETE FROM esign")
        db.ex("DELETE FROM esign_fail")
        db.ex(
            "INSERT INTO esign(ts, signer, signer_name, kind, ref, decision, meaning, comment, obj_hash, prev_hash, hash, sig) "
            "VALUES('2026-12-20T00:00:00Z','svc-ops','Ops','change','chg-1','approved','','ok','','','h1','')"
        )
        for _ in range(3):
            db.ex("INSERT INTO esign_fail(username, ts) VALUES('svc-ops', '2026-12-20T00:01:00Z')")
        r = self.client.get("/api/v1/compliance/esign-approval-audit", headers=self.headers)
        self.assertEqual(r.status_code, 200)
        ids = {f["check_id"] for f in r.json()["findings"]}
        self.assertIn("ESIGN-UNSIGNED-OR-NO-HASH", ids)
        self.assertIn("ESIGN-MISSING-MEANING", ids)
        self.assertIn("ESIGN-FAILED-BURST", ids)
        rm = self.client.get("/api/v1/compliance/esign-approval-audit?format=md", headers=self.headers)
        self.assertEqual(rm.status_code, 200)

    def test_pillar_62_audit_bundle_freshness(self):
        from app import db
        db.ex("DELETE FROM audit_bundle_runs")
        db.ex(
            "INSERT INTO audit_bundle_runs(org_id, bundle_id, filename, artifact_count, size_bytes, bundle_sha256, manifest_sha256, signed, signer_fingerprint, actor, created_at) "
            "VALUES(?, 'b-001', 'b.zip', 0, 0, '', '', 0, '', 'svc-ops', '2025-01-01T00:00:00Z')",
            (self.org_id,),
        )
        r = self.client.get("/api/v1/compliance/audit-bundle-freshness-audit", headers=self.headers)
        self.assertEqual(r.status_code, 200)
        ids = {f["check_id"] for f in r.json()["findings"]}
        self.assertIn("ABUNDLE-MISSING-DIGEST", ids)
        self.assertIn("ABUNDLE-UNSIGNED", ids)
        self.assertIn("ABUNDLE-EMPTY-ARTIFACTS", ids)
        self.assertIn("ABUNDLE-STALE-EXPORT", ids)

    def test_pillar_63_audit_pbc_readiness(self):
        from app import db
        db.ex("DELETE FROM audit_window")
        db.ex("DELETE FROM audit_pbc_item")
        db.ex(
            "INSERT INTO audit_window(org_id, title, starts_at, ends_at, status) "
            "VALUES(?, 'FY26 SOC2', '2025-01-01T00:00:00Z', '2025-06-01T00:00:00Z', 'open')",
            (self.org_id,),
        )
        wid = db.q("SELECT id FROM audit_window LIMIT 1")[0]["id"]
        db.ex(
            "INSERT INTO audit_pbc_item(window_id, org_id, ref_code, title, owner_username, due_date, status, evidence_sha256) "
            "VALUES(?, ?, 'PBC-01', 'Access Review', '', '2025-05-01', 'submitted', '')",
            (wid, self.org_id),
        )
        r = self.client.get("/api/v1/compliance/audit-pbc-readiness-audit", headers=self.headers)
        self.assertEqual(r.status_code, 200)
        ids = {f["check_id"] for f in r.json()["findings"]}
        self.assertIn("PBC-WINDOW-EXPIRED-OPEN", ids)
        self.assertIn("PBC-ITEM-OVERDUE", ids)
        self.assertIn("PBC-UNHASHED-EVIDENCE", ids)
        self.assertIn("PBC-UNASSIGNED-OWNER", ids)

    def test_pillar_64_evidence_vault_custody(self):
        from app import db
        db.ex("DELETE FROM evidence_vault_artifacts")
        db.ex("DELETE FROM class_c_captures")
        db.ex(
            "INSERT INTO evidence_vault_artifacts(org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, ocr_status, control_id, uploaded_by, uploaded_ts) "
            "VALUES(?, 'Scan PDF', 'scan.pdf', 'application/pdf', 'pdf', 120, 'badhash', 'x/scan.pdf', 'failed', '', 'svc-ops', '2026-12-01T00:00:00Z')",
            (self.org_id,),
        )
        db.ex(
            "INSERT INTO class_c_captures(org_id, control_id, title, owner, next_due_ts, created_by, created_ts) "
            "VALUES(?, 'AC-2', 'Quarterly Check', 'svc-ops', '2025-01-01T00:00:00Z', 'svc-ops', '2024-10-01T00:00:00Z')",
            (self.org_id,),
        )
        r = self.client.get("/api/v1/compliance/evidence-vault-custody-audit", headers=self.headers)
        self.assertEqual(r.status_code, 200)
        ids = {f["check_id"] for f in r.json()["findings"]}
        self.assertIn("EVAULT-MISSING-SHA256", ids)
        self.assertIn("EVAULT-OCR-FAILED", ids)
        self.assertIn("EVAULT-ORPHAN-ARTIFACT", ids)
        self.assertIn("EVAULT-CAPTURE-OVERDUE", ids)

    def test_pillar_65_host_port_exposure(self):
        from app import db
        db.ex("DELETE FROM host_listening_ports")
        db.ex(
            "INSERT INTO host_listening_ports(org_id, asset_id, proto, port, bind_addr, process) "
            "VALUES(?, 101, 'tcp', 23, '0.0.0.0', 'telnetd')",
            (self.org_id,),
        )
        db.ex(
            "INSERT INTO host_listening_ports(org_id, asset_id, proto, port, bind_addr, process) "
            "VALUES(?, 102, 'tcp', 6379, '0.0.0.0', '')",
            (self.org_id,),
        )
        r = self.client.get("/api/v1/compliance/host-port-exposure-audit", headers=self.headers)
        self.assertEqual(r.status_code, 200)
        ids = {f["check_id"] for f in r.json()["findings"]}
        self.assertIn("EXP-LEGACY-CLEARTEXT-PORT", ids)
        self.assertIn("EXP-WILDCARD-DB-OR-MGMT", ids)
        self.assertIn("EXP-UNKNOWN-PROCESS", ids)

    def test_pillar_66_cert_ct_radar_hygiene(self):
        from app import db
        db.ex("DELETE FROM cert_ct_discoveries")
        db.ex("DELETE FROM cert_renewal_milestones")
        db.ex(
            "INSERT INTO cert_ct_discoveries(org_id, domain, cert_sha256, common_name, issuer, not_after, tracked_in_cmdb) "
            "VALUES(?, 'example.com', ?, 'shadow.example.com', 'TestCA', '2025-01-01T00:00:00Z', 0)",
            (self.org_id, "a" * 64),
        )
        db.ex(
            "INSERT INTO cert_renewal_milestones(org_id, cert_key, cert_name, device_name, status, target_date, owner) "
            "VALUES(?, 'k1', 'api.example.com', 'srv-01', 'planned', '2025-02-01', '')",
            (self.org_id,),
        )
        r = self.client.get("/api/v1/compliance/cert-ct-radar-audit", headers=self.headers)
        self.assertEqual(r.status_code, 200)
        ids = {f["check_id"] for f in r.json()["findings"]}
        self.assertIn("CRADAR-UNTRACKED-CT-CERT", ids)
        self.assertIn("CRADAR-CT-CERT-EXPIRED", ids)
        self.assertIn("CRADAR-MILESTONE-OVERDUE", ids)
        self.assertIn("CRADAR-MILESTONE-NO-OWNER", ids)

    def test_unified_66_pillar_index(self):
        r = self.client.get("/api/v1/compliance/enterprise-server-posture", headers=self.headers)
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["summary"]["pillars_total"], 66)
        names = {p["key"] for p in data["pillars"]}
        for p in (
            "esign_approval_integrity",
            "audit_bundle_freshness",
            "audit_pbc_readiness",
            "evidence_vault_custody",
            "host_port_exposure",
            "cert_ct_radar_hygiene",
        ):
            self.assertIn(p, names)

"""Comprehensive offline fixture test suite for B-65 (Deterministic Cloud Posture Evaluator).

Uses an isolated temp SQLite DB and DATA_DIR, realistic offline cloud_inv_resources
fixtures across AWS, Azure, and GCP (RFC 5737 IPs only, zero secrets, zero company names),
and verifies:
  1. Deterministic pass/fail/N/A evaluation across all 4 control domains & 3 providers.
  2. Idempotent re-evaluation (identical evidence_hash & evidence_sha256, zero duplicate rows).
  3. Shared compliance evidence vault emission (evidence_vault_artifacts + evidence_vault_links).
  4. Strict multi-tenant org isolation (UI, evaluator, and API).
  5. Strict-CSP & WCAG HTML (/compliance/cloud-posture: zero style=, zero inline <script>,
     scope="col" on all <th>, zero internal B-nn/E-nn/RS-nnn IDs).
  6. RBAC enforcement (ISSO can trigger evaluation; Auditor is read-only 403 on POST).
  7. Formula-safe CSV and JSON exports.
  8. Integrator API GET /api/v1/compliance/cloud-posture (auth, scope, filters, pagination,
     X-API-Version: 1, X-Request-Id, ErrorEnvelope).
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _make_token(client, db, name: str, org_id: int, scopes: str) -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, "b65-test", db.now()),
        )
    r = client.post("/oauth/token", auth=(cid, sec), data={"grant_type": "client_credentials"})
    assert r.status_code == 200, r.text
    return r.json()["access_token"]


def _login_client(app, username: str, password: str):
    from fastapi.testclient import TestClient

    cl = TestClient(app)
    r = cl.get("/login")
    m = re.search(r'name="csrf-token" content="([^"]+)"', r.text)
    csrf = m.group(1) if m else ""
    resp = cl.post("/login", data={"username": username, "password": password, "csrf_token": csrf}, follow_redirects=False)
    assert resp.status_code in (302, 303), f"Login failed for {username}: {resp.status_code}"
    r2 = cl.get("/compliance/cloud-posture")
    m2 = re.search(r'name="csrf-token" content="([^"]+)"', r2.text)
    csrf2 = m2.group(1) if m2 else ""
    return cl, csrf2


def _seed_org1_resources(db) -> None:
    ts = db.now()
    rows = [
        # ---- AWS ----
        (1, "aws", "111122223333", "us-east-1", "iam_root", "root-acct", "Root Account", "active",
         json.dumps({"mfa_enabled": False, "is_root": True})),
        (1, "aws", "111122223333", "us-east-1", "iam_user", "ops-user-1", "Ops User 1", "active",
         json.dumps({"mfa_enabled": True, "access_key_age_days": 120, "wildcard_admin": False})),
        (1, "aws", "111122223333", "us-east-1", "iam_policy", "pol-wildcard", "Wildcard Admin", "active",
         json.dumps({"actions": "*", "resources": "*"})),
        (1, "aws", "111122223333", "us-east-1", "iam_role", "role-readonly", "ReadOnly Role", "active",
         json.dumps({"role": "readonly", "wildcard_admin": False})),
        (1, "aws", "111122223333", "us-east-1", "cloudtrail", "trail-main", "Main Trail", "active",
         json.dumps({"enabled": True, "multi_region": True, "log_validation": True})),
        (1, "aws", "111122223333", "us-west-2", "cloudtrail", "trail-legacy", "Legacy Trail", "active",
         json.dumps({"enabled": True, "multi_region": False, "log_validation": False})),
        (1, "aws", "111122223333", "us-east-1", "s3_bucket", "bucket-secure-logs", "Secure Logs", "active",
         json.dumps({"encrypted": True, "public_access": False, "block_public_access": True})),
        (1, "aws", "111122223333", "us-east-1", "s3_bucket", "bucket-public-assets", "Public Assets", "active",
         json.dumps({"encrypted": True, "public_access": True})),
        (1, "aws", "111122223333", "us-east-1", "rds_instance", "db-unencrypted", "Unencrypted DB", "available",
         json.dumps({"encrypted": False})),
        (1, "aws", "111122223333", "us-east-1", "security_group", "sg-open-ssh", "Open SSH SG", "active",
         json.dumps({"ingress_rules": [{"cidr": "0.0.0.0/0", "from_port": 22, "to_port": 22, "action": "allow"}]})),
        (1, "aws", "111122223333", "us-east-1", "security_group", "sg-bastion-rfc5737", "Restricted SG", "active",
         json.dumps({"ingress_rules": [{"cidr": "198.51.100.0/24", "from_port": 22, "to_port": 22, "action": "allow"}]})),

        # ---- Azure ----
        (1, "azure", "sub-0001-alpha", "eastus", "subscription_admin", "az-admin-1", "Sub Admin", "active",
         json.dumps({"mfa_enabled": True})),
        (1, "azure", "sub-0001-alpha", "eastus", "role_assignment", "ra-owner-wide", "Owner Role", "active",
         json.dumps({"role": "owner", "wildcard_admin": True})),
        (1, "azure", "sub-0001-alpha", "eastus", "app_credential", "cred-fresh", "Fresh App Cred", "active",
         json.dumps({"key_age_days": 30})),
        (1, "azure", "sub-0001-alpha", "eastus", "diagnostic_setting", "diag-prod", "Prod Diag", "enabled",
         json.dumps({"enabled": True, "retention_days": 365})),
        (1, "azure", "sub-0001-alpha", "eastus", "diagnostic_setting", "diag-short", "Short Retention", "enabled",
         json.dumps({"enabled": True, "retention_days": 30})),
        (1, "azure", "sub-0001-alpha", "eastus", "storage_account", "stsecure01", "Secure Storage", "active",
         json.dumps({"encrypted": True, "allow_blob_public_access": False})),
        (1, "azure", "sub-0001-alpha", "eastus", "blob_container", "blob-pub-01", "Public Blob", "active",
         json.dumps({"encrypted": True, "allow_blob_public_access": True})),
        (1, "azure", "sub-0001-alpha", "eastus", "sql_database", "azsql-plain", "Plain SQL", "online",
         json.dumps({"encryption_at_rest": False})),
        (1, "azure", "sub-0001-alpha", "eastus", "nsg", "nsg-open-rdp", "Open RDP NSG", "active",
         json.dumps({"ingress_rules": [{"source": "::/0", "destination_port_range": "3389", "action": "allow"}]})),

        # ---- GCP ----
        (1, "gcp", "proj-alpha-01", "us-central1", "org_admin", "gcp-org-admin", "GCP Org Admin", "active",
         json.dumps({"mfa_enabled": False})),
        (1, "gcp", "proj-alpha-01", "us-central1", "iam_binding", "bind-viewer", "Viewer Binding", "active",
         json.dumps({"role": "roles/viewer", "wildcard_admin": False})),
        (1, "gcp", "proj-alpha-01", "us-central1", "cloud_audit_log", "gcp-audit-ok", "Audit OK", "enabled",
         json.dumps({"enabled": True, "data_access_enabled": True})),
        (1, "gcp", "proj-alpha-01", "us-central1", "cloud_audit_log", "gcp-audit-off", "Audit Off", "disabled",
         json.dumps({"enabled": False})),
        (1, "gcp", "proj-alpha-01", "us-central1", "gcs_bucket", "gcs-cmek-private", "Private GCS", "active",
         json.dumps({"cmek_enabled": True, "public_access": False})),
        (1, "gcp", "proj-alpha-01", "us-central1", "gcs_bucket", "gcs-allusers", "Public GCS", "active",
         json.dumps({"encrypted": True, "all_users": True})),
        (1, "gcp", "proj-alpha-01", "us-central1", "cloudsql_instance", "gcp-sql-plain", "Plain CloudSQL", "runnable",
         json.dumps({"encrypted": False})),
        (1, "gcp", "proj-alpha-01", "us-central1", "vpc_firewall", "fw-corp-rfc5737", "Restricted FW", "active",
         json.dumps({"ingress_rules": [{"source_ranges": ["203.0.113.0/24"], "ports": ["22"], "action": "allow"}]})),
    ]
    with db.conn() as c:
        for r in rows:
            c.execute(
                "INSERT OR REPLACE INTO cloud_inv_resources("
                "org_id, provider, account_or_project, region, resource_type, resource_id, name, state, tags_json, synced_at"
                ") VALUES(?,?,?,?,?,?,?,?,?,?)",
                (*r, ts),
            )


def _seed_org2_resources(db) -> None:
    ts = db.now()
    rows = [
        (2, "aws", "=HYPERLINK(1)", "us-east-1", "s3_bucket", "=SUM(A1:A2)", "Formula Bucket", "active",
         json.dumps({"encrypted": False, "public_access": True})),
    ]
    with db.conn() as c:
        for r in rows:
            c.execute(
                "INSERT OR REPLACE INTO cloud_inv_resources("
                "org_id, provider, account_or_project, region, resource_type, resource_id, name, state, tags_json, synced_at"
                ") VALUES(?,?,?,?,?,?,?,?,?,?)",
                (*r, ts),
            )


@pytest.fixture(scope="module")
def env_app():
    tmpdir = tempfile.mkdtemp(prefix="mmit-b65-")
    old_env = {k: os.environ.get(k) for k in (
        "ITOPS_DB", "DATA_DIR", "ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4",
    )}
    os.environ["ITOPS_DB"] = os.path.join(tmpdir, "t.db")
    os.environ["DATA_DIR"] = tmpdir
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        os.environ[k] = "0"

    from fastapi.testclient import TestClient
    from app.main import app
    from app import db
    from app.p4 import cloud_posture

    with TestClient(app) as client:
        with db.conn() as c:
            if not c.execute("SELECT 1 FROM orgs WHERE id=1").fetchone():
                c.execute("INSERT INTO orgs(id, name) VALUES(1, 'Alpha Cloud Org')")
            if not c.execute("SELECT 1 FROM orgs WHERE id=2").fetchone():
                c.execute("INSERT INTO orgs(id, name) VALUES(2, 'Beta Cloud Org')")

            pw = db.hashpw("TestPass!2026LongEnough")
            users_spec = [
                ("b65_org1_isso", "Org1 ISSO", "ISSO", 0, 1, "isso"),
                ("b65_org1_auditor", "Org1 Auditor", "Auditor", 0, 1, "readonly"),
                ("b65_org2_isso", "Org2 ISSO", "ISSO", 0, 2, "isso"),
            ]
            for uname, name, grps, pa, oid, role in users_spec:
                if not c.execute("SELECT 1 FROM users WHERE username=?", (uname,)).fetchone():
                    c.execute(
                        "INSERT INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw) VALUES(?,?,?,?,?,?,?,0)",
                        (uname, pw, name, f"{uname}@example.com", grps, "local", pa),
                    )
                if not c.execute("SELECT 1 FROM org_members WHERE username=? AND org_id=?", (uname, oid)).fetchone():
                    c.execute(
                        "INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)",
                        (uname, oid, role),
                    )

        _seed_org1_resources(db)
        _seed_org2_resources(db)

        tok_org1_read = _make_token(client, db, "b65-org1-read", 1, "compliance:read")
        tok_org1_wrong_scope = _make_token(client, db, "b65-org1-assets", 1, "assets:read")
        tok_org2_read = _make_token(client, db, "b65-org2-read", 2, "compliance:read")

        yield {
            "tmpdir": tmpdir,
            "client": client,
            "app": app,
            "db": db,
            "mod": cloud_posture,
            "pw": "TestPass!2026LongEnough",
            "tok_org1_read": tok_org1_read,
            "tok_org1_wrong_scope": tok_org1_wrong_scope,
            "tok_org2_read": tok_org2_read,
        }

    for k, v in old_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    shutil.rmtree(tmpdir, ignore_errors=True)


def test_module_registration_servicenow_last():
    from app.p4 import MODULES
    assert "cloud_posture" in MODULES
    assert MODULES[-1] == "servicenow"
    assert MODULES.index("cloud_posture") < MODULES.index("servicenow")


def test_deterministic_evaluation_and_idempotency(env_app):
    mod = env_app["mod"]
    db = env_app["db"]

    run1 = mod.evaluate_org_posture(1, actor="b65_org1_isso")
    assert run1["resources_evaluated"] == 28
    assert run1["total_findings"] > 0
    assert run1["passed"] > 0
    assert run1["failed"] > 0
    assert len(run1["evidence_sha256"]) == 64
    assert run1["evidence_artifact_id"] is not None

    rows1, summary1 = mod.list_posture_findings(1)
    hashes1 = {(r["provider"], r["resource_id"], r["rule_id"]): (r["status"], r["evidence_hash"]) for r in rows1}

    # Verify all 3 providers and all 4 domains have both pass and fail findings
    for prov in ("aws", "azure", "gcp"):
        assert summary1["by_provider"][prov]["pass"] >= 1, f"Missing pass for {prov}"
        assert summary1["by_provider"][prov]["fail"] >= 1, f"Missing fail for {prov}"
    for dom in ("iam_mfa", "audit_logging", "encryption_at_rest", "public_exposure"):
        assert summary1["by_domain"][dom]["pass"] >= 1, f"Missing pass for {dom}"
        assert summary1["by_domain"][dom]["fail"] >= 1, f"Missing fail for {dom}"

    # Spot-check exact deterministic rules
    assert hashes1[("aws", "root-acct", "CP-IAM-001")][0] == "fail"
    assert hashes1[("aws", "ops-user-1", "CP-IAM-001")][0] == "pass"
    assert hashes1[("aws", "ops-user-1", "CP-IAM-003")][0] == "fail"
    assert hashes1[("aws", "pol-wildcard", "CP-IAM-002")][0] == "fail"
    assert hashes1[("aws", "trail-main", "CP-LOG-001")][0] == "pass"
    assert hashes1[("aws", "trail-legacy", "CP-LOG-001")][0] == "fail"
    assert hashes1[("aws", "db-unencrypted", "CP-ENC-001")][0] == "fail"
    assert hashes1[("aws", "bucket-public-assets", "CP-EXP-001")][0] == "fail"
    assert hashes1[("aws", "sg-open-ssh", "CP-EXP-002")][0] == "fail"
    assert hashes1[("aws", "sg-bastion-rfc5737", "CP-EXP-002")][0] == "pass"
    assert hashes1[("azure", "nsg-open-rdp", "CP-EXP-002")][0] == "fail"
    assert hashes1[("gcp", "gcs-allusers", "CP-EXP-001")][0] == "fail"
    assert hashes1[("gcp", "fw-corp-rfc5737", "CP-EXP-002")][0] == "pass"

    # Re-run: must be strictly idempotent (same row count, same hashes, same shared evidence artifact, no duplicates)
    run2 = mod.evaluate_org_posture(1, actor="b65_org1_isso")
    assert run2["evidence_sha256"] == run1["evidence_sha256"]
    assert run2["evidence_artifact_id"] == run1["evidence_artifact_id"]

    rows2, _ = mod.list_posture_findings(1)
    assert len(rows2) == len(rows1)
    hashes2 = {(r["provider"], r["resource_id"], r["rule_id"]): (r["status"], r["evidence_hash"]) for r in rows2}
    assert hashes2 == hashes1

    # Verify shared compliance evidence vault emission & control links (zero duplicates)
    arts = db.q(
        "SELECT id, sha256, verified_ok FROM evidence_vault_artifacts WHERE org_id=1 AND assessment_ref=?",
        (mod.EVIDENCE_ASSESSMENT_REF,),
    )
    assert len(arts) == 1
    assert arts[0]["sha256"] == run1["evidence_sha256"]
    assert arts[0]["verified_ok"] == 1

    links = db.q(
        "SELECT control_id FROM evidence_vault_links WHERE org_id=1 AND artifact_id=? AND framework_key='nist-800-53'",
        (arts[0]["id"],),
    )
    linked_ids = {r["control_id"] for r in links}
    assert linked_ids == {"IA-2", "AC-6", "AU-2", "AU-12", "SC-28", "SC-7", "AC-3"}


def test_org_isolation_and_formula_safe_exports(env_app):
    mod = env_app["mod"]
    run_o2 = mod.evaluate_org_posture(2, actor="b65_org2_isso")
    assert run_o2["resources_evaluated"] == 1
    assert run_o2["failed"] == 2  # CP-ENC-001 + CP-EXP-001

    rows1, _ = mod.list_posture_findings(1)
    rows2, _ = mod.list_posture_findings(2)
    assert all(r["org_id"] == 1 for r in rows1)
    assert all(r["org_id"] == 2 for r in rows2)
    assert not any(r["resource_id"] == "=SUM(A1:A2)" for r in rows1)

    # Formula-safe CSV export for Org 2
    cl2, _ = _login_client(env_app["app"], "b65_org2_isso", env_app["pw"])
    r_csv = cl2.get("/compliance/cloud-posture/export.csv")
    assert r_csv.status_code == 200
    parsed = list(csv.reader(io.StringIO(r_csv.text)))
    assert len(parsed) == 3  # header + 2 findings
    assert parsed[1][1].startswith("'") and "=HYPERLINK(1)" in parsed[1][1]
    assert parsed[1][4].startswith("'") and "=SUM(A1:A2)" in parsed[1][4]

    r_json = cl2.get("/compliance/cloud-posture/export.json")
    assert r_json.status_code == 200
    jdoc = r_json.json()
    assert jdoc["schema"] == "mmit.cloud_posture.export.v1"
    assert jdoc["count"] == 2
    assert all(i["org_id"] == 2 for i in jdoc["items"])


def test_ui_strict_csp_wcag_and_rbac(env_app):
    cl_isso, csrf_isso = _login_client(env_app["app"], "b65_org1_isso", env_app["pw"])
    r = cl_isso.get("/compliance/cloud-posture")
    assert r.status_code == 200
    html = r.text

    # Strict CSP: zero inline style= in rendered HTML and zero <script> / style= in cloud_inv_posture.html
    assert not re.search(r'\sstyle\s*=', html, re.I), "Inline style= attribute found"
    tpl_src = open(os.path.join(ROOT, "app", "templates", "cloud_inv_posture.html"), encoding="utf-8").read()
    assert not re.search(r"<script\b", tpl_src, re.I), "<script> tag found in cloud_inv_posture.html"
    assert not re.search(r'\sstyle\s*=', tpl_src, re.I), "Inline style= found in cloud_inv_posture.html"
    for m in re.finditer(r"<script\b([^>]*)>(.*?)</script>", html, re.I | re.S):
        attrs, body = m.group(1), m.group(2).strip()
        assert ('src="' in attrs or 'nonce="' in attrs) or not body, f"Un-nonced inline <script> found: {body[:80]}"

    # WCAG: every <th> has scope="col"
    ths = re.findall(r"<th\b[^>]*>", html, re.I)
    assert len(ths) >= 12
    for th in ths:
        assert 'scope="col"' in th, f"Missing scope=col on {th}"

    # Zero internal B-nn / E-nn / RS-nnn IDs in visible HTML
    assert not re.search(r"\b(?:B-\d{2}|E-\d{2}|RS-\d{3})\b", html)

    # ISSO can trigger evaluation POST
    r_post = cl_isso.post("/compliance/cloud-posture/evaluate", data={"csrf_token": csrf_isso}, follow_redirects=False)
    assert r_post.status_code in (302, 303)

    # Auditor can read UI and exports, but gets 403 on POST evaluate
    cl_aud, csrf_aud = _login_client(env_app["app"], "b65_org1_auditor", env_app["pw"])
    assert cl_aud.get("/compliance/cloud-posture").status_code == 200
    assert cl_aud.get("/compliance/cloud-posture/export.csv").status_code == 200
    r_aud_post = cl_aud.post("/compliance/cloud-posture/evaluate", data={"csrf_token": csrf_aud}, follow_redirects=False)
    assert r_aud_post.status_code == 403


def test_api_v1_cloud_posture_contract_filters_and_isolation(env_app):
    client = env_app["client"]
    tok1 = env_app["tok_org1_read"]
    tok_wrong = env_app["tok_org1_wrong_scope"]
    tok2 = env_app["tok_org2_read"]

    # Unauthenticated -> 401 ErrorEnvelope + X-API-Version: 1 + X-Request-Id
    r_unauth = client.get("/api/v1/compliance/cloud-posture")
    assert r_unauth.status_code == 401
    assert r_unauth.headers.get("x-api-version") == "1"
    assert r_unauth.headers.get("x-request-id")
    body_unauth = r_unauth.json()
    assert "error" in body_unauth and body_unauth["error"]["request_id"] == r_unauth.headers["x-request-id"]

    # Wrong scope -> 403 ErrorEnvelope
    r_scope = client.get("/api/v1/compliance/cloud-posture", headers={"Authorization": f"Bearer {tok_wrong}"})
    assert r_scope.status_code == 403
    assert r_scope.headers.get("x-api-version") == "1"

    # Cross-org access -> 403 ErrorEnvelope
    r_xorg = client.get("/api/v1/compliance/cloud-posture?org_id=2", headers={"Authorization": f"Bearer {tok1}"})
    assert r_xorg.status_code == 403

    # Invalid filter -> 400 ErrorEnvelope
    r_bad = client.get("/api/v1/compliance/cloud-posture?provider=oracle", headers={"Authorization": f"Bearer {tok1}"})
    assert r_bad.status_code == 400
    assert r_bad.json()["error"]["code"] == "invalid_parameter"

    # Valid filtered + paginated request
    r_ok = client.get(
        "/api/v1/compliance/cloud-posture?provider=aws&status=fail&limit=3",
        headers={"Authorization": f"Bearer {tok1}", "X-Request-Id": "b65-req-001"},
    )
    assert r_ok.status_code == 200
    assert r_ok.headers.get("x-api-version") == "1"
    assert r_ok.headers.get("x-request-id") == "b65-req-001"
    assert r_ok.headers.get("etag")
    assert r_ok.headers.get("x-page-limit") == "3"
    data = r_ok.json()
    assert data["count"] == 3
    assert data["total"] >= 3
    assert all(item["provider"] == "aws" and item["status"] == "fail" and item["org_id"] == 1 for item in data["items"])
    assert "summary" in data and data["summary"]["org_id"] == 1
    assert set(data["summary"]["by_provider"].keys()) == {"aws", "azure", "gcp"}
    assert set(data["summary"]["by_domain"].keys()) == {"iam_mfa", "audit_logging", "encryption_at_rest", "public_exposure"}

    # Org 2 token sees only Org 2 findings
    r_o2 = client.get("/api/v1/compliance/cloud-posture", headers={"Authorization": f"Bearer {tok2}"})
    assert r_o2.status_code == 200
    d2 = r_o2.json()
    assert d2["total"] == 2
    assert all(item["org_id"] == 2 for item in d2["items"])

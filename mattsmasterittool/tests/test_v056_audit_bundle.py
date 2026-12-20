"""Comprehensive test suite for One-Click Assessor Audit Bundle Builder (0.56.0-beta.1)."""
from __future__ import annotations

import atexit
import csv
import hashlib
import io
import json
import os
import re
import shutil
import sys
import tempfile
import zipfile
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from openpyxl import load_workbook

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _make_token(client, db, name: str, org_id: int, scopes: str) -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, "audit-bundle-test", db.now()),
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
    resp = cl.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code in (302, 303), f"Login failed for {username}: {resp.status_code}"
    return cl


def _extract_csrf(html: str) -> str:
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    if m:
        return m.group(1)
    m2 = re.search(r'name="csrf-token" content="([^"]+)"', html)
    return m2.group(1) if m2 else ""


def _assert_strict_csp_and_wcag(html: str) -> None:
    assert "style=" not in html.lower(), "Inline style= attribute forbidden under strict CSP"
    assert not re.search(r"<script(?![^>]*\b(?:src|nonce)=)[^>]*>", html, re.I), "Un-nonced inline <script> forbidden"
    ths = re.findall(r"<th\b[^>]*>", html, re.I)
    assert ths, "Expected at least one <th> table header"
    for th in ths:
        assert 'scope="col"' in th or "scope='col'" in th, f"Missing scope='col' on {th}"


def _verify_zip_integrity(zip_bytes: bytes) -> tuple[zipfile.ZipFile, dict, dict[str, str]]:
    zf = zipfile.ZipFile(io.BytesIO(zip_bytes), "r")
    names = zf.namelist()
    for n in names:
        assert not n.startswith("/") and ".." not in n.split("/") and "\\" not in n, f"Unsafe path in ZIP: {n}"
    assert "manifest.json" in names
    assert "SHA256SUMS" in names

    manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
    sums_text = zf.read("SHA256SUMS").decode("utf-8")
    sums_map: dict[str, str] = {}
    for line in sums_text.strip().splitlines():
        digest, fname = line.split("  ", 1)
        assert len(digest) == 64
        sums_map[fname] = digest

    expected_hashed = sorted(n for n in names if n != "SHA256SUMS")
    assert sorted(sums_map.keys()) == expected_hashed
    for fname, expected_sha in sums_map.items():
        actual_sha = hashlib.sha256(zf.read(fname)).hexdigest()
        assert actual_sha == expected_sha, f"SHA256SUMS mismatch for {fname}"

    for art in manifest["artifacts"]:
        assert art["filename"] in sums_map
        assert art["sha256"] == sums_map[art["filename"]]
        assert art["size_bytes"] == len(zf.read(art["filename"]))

    return zf, manifest, sums_map


@pytest.fixture(scope="module")
def env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit-v056-audit-bundle-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import audit_bundle, grc
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    org_a = 81
    org_b = 82
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    past_due = (now_dt - timedelta(days=10)).strftime("%Y-%m-%d")
    pw = "AuditBundlePass99!"

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, ?)", (org_a, "Audit Alpha Org"))
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, ?)", (org_b, "Audit Beta Org"))

        for uname, groups, is_plat, auditor, org_map in (
            ("ab_admin", "Admin", 1, 0, (org_a, org_b)),
            ("ab_isso", "ISSO", 0, 0, (org_a,)),
            ("ab_auditor", "Auditor", 0, 1, (org_a,)),
            ("ab_helpdesk", "Help Desk", 0, 0, (org_a,)),
            ("ab_orgb", "ISSO", 0, 0, (org_b,)),
        ):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',?,0,?,1)",
                (uname, db.hashpw(pw), uname, f"{uname}@example.test", groups, is_plat, auditor),
            )
            c.execute("DELETE FROM org_members WHERE username=?", (uname,))
            for oid in org_map:
                c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(?, ?, ?)", (oid, uname, "tenant_admin"))

        # Seed Org A POA&M with formula injection payloads AND secret-like tokens
        cur = c.execute(
            "INSERT INTO poam_plans(org_id, system_name, org_display, created_by, created, updated) "
            "VALUES(?, ?, ?, ?, ?, ?)",
            (org_a, "Alpha Core System", "Audit Alpha Org", "ab_isso", now_iso, now_iso),
        )
        plan_a = int(cur.lastrowid)
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, poc, "
            "scheduled_completion, milestones, identified_by, risk_level, status, comments, created, updated) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                plan_a,
                org_a,
                "=CMD|' /C calc'!A0",
                "+SUM(1,2) Weakness with secret ghp_abcdefghijklmnopqrstuvwxyz1234",
                "AC-2",
                "@evil_poc",
                past_due,
                "-1+1 milestone",
                "Scanner",
                "High",
                "Ongoing",
                "Bearer superSecretTokenValue987654321",
                now_iso,
                now_iso,
            ),
        )

        # Seed Org B POA&M (must NEVER leak into Org A bundle)
        cur_b = c.execute(
            "INSERT INTO poam_plans(org_id, system_name, org_display, created_by, created, updated) "
            "VALUES(?, ?, ?, ?, ?, ?)",
            (org_b, "Beta Secret System", "Audit Beta Org", "ab_orgb", now_iso, now_iso),
        )
        plan_b = int(cur_b.lastrowid)
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, poc, "
            "scheduled_completion, milestones, identified_by, risk_level, status, comments, created, updated) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                plan_b,
                org_b,
                "BETA-999",
                "BETA_ONLY_WEAKNESS_MARKER",
                "SC-7",
                "beta_poc",
                past_due,
                "beta milestone",
                "Scanner",
                "High",
                "Ongoing",
                "beta comment",
                now_iso,
                now_iso,
            ),
        )

        # Seed Org A & Org B CP-9 restore tests
        c.execute(
            "INSERT INTO backup_restore_tests(org_id, backup_name, backup_sha256, backup_format, status, "
            "integrity_ok, integrity_detail, table_count, parity_status, audit_chain_status, "
            "audit_rows_checked, duration_ms, scratch_cleaned, actor, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_a, "/var/secret/path/alpha-backup.tar.gz", "a" * 64, "tar.gz", "pass", 1, "ok", 42, "pass", "ok", 10, 120, 1, "ab_isso", now_iso),
        )
        c.execute(
            "INSERT INTO backup_restore_tests(org_id, backup_name, backup_sha256, backup_format, status, "
            "integrity_ok, integrity_detail, table_count, parity_status, audit_chain_status, "
            "audit_rows_checked, duration_ms, scratch_cleaned, actor, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_b, "beta-only-backup.tar.gz", "b" * 64, "tar.gz", "fail", 0, "BETA_RESTORE_MARKER", 10, "fail", "ok", 2, 50, 1, "ab_orgb", now_iso),
        )

        # Seed Org A & Org B Auto-Evidence events + Vault artifacts
        c.execute(
            "INSERT INTO auto_evidence_events(org_id, event_type, source_id, controls_json, title, summary, "
            "sha256, evidence_artifact_id, actor, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (org_a, "change_completed", "CHG-ALPHA-1", '["CM-3"]', "Alpha Change Evidence", "Alpha change mmit_pat_secretvalue123456", "c" * 64, None, "ab_isso", now_iso),
        )
        c.execute(
            "INSERT INTO auto_evidence_events(org_id, event_type, source_id, controls_json, title, summary, "
            "sha256, evidence_artifact_id, actor, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (org_b, "change_completed", "CHG-BETA-9", '["CM-3"]', "Beta Change Evidence", "BETA_AUTO_EVIDENCE_MARKER", "d" * 64, None, "ab_orgb", now_iso),
        )

    tok_a = _make_token(client, db, "ab_tok_a", org_a, "compliance:read")
    tok_b = _make_token(client, db, "ab_tok_b", org_b, "compliance:read")
    tok_wrong_scope = _make_token(client, db, "ab_tok_assets", org_a, "assets:read")

    yield SimpleNamespace(
        app=main_mod.app,
        client=client,
        db=db,
        audit_bundle=audit_bundle,
        grc=grc,
        org_a=org_a,
        org_b=org_b,
        pw=pw,
        tok_a=tok_a,
        tok_b=tok_b,
        tok_wrong_scope=tok_wrong_scope,
    )
    client.__exit__(None, None, None)


def test_full_bundle_structure_hashes_and_oscal_unsigned(env, monkeypatch):
    monkeypatch.delenv("MMIT_AUDIT_BUNDLE_ED25519_KEY_PEM", raising=False)
    monkeypatch.delenv("MMIT_AUDIT_BUNDLE_ED25519_KEY_FILE", raising=False)

    res = env.audit_bundle.build_audit_bundle(env.org_a, actor="ab_isso", source="test")
    assert res["signed"] is False
    assert res["signer_fingerprint"] == ""
    assert res["artifact_count"] == 9  # 7 sections -> 9 artifact files

    zf, manifest, sums_map = _verify_zip_integrity(res["zip_bytes"])
    names = set(zf.namelist())
    expected_artifacts = {
        "auto-evidence-index.json",
        "conmon-readiness.json",
        "conmon-readiness.pdf",
        "cp9-restore-tests.json",
        "crypto-atrest-inventory.json",
        "itil-iso20k-crosswalk.xlsx",
        "oscal-assessment-results.json",
        "poam.csv",
        "poam.xlsx",
    }
    assert expected_artifacts.issubset(names)
    assert "manifest.json.sig" not in names
    assert "manifest.pub.pem" not in names
    assert manifest["signed"] is False
    assert manifest["org_id"] == env.org_a
    assert manifest["artifact_count"] == len(expected_artifacts)

    # Verify PDF magic header
    assert zf.read("conmon-readiness.pdf").startswith(b"%PDF")

    # Verify OSCAL 1.2.3 schema validation
    oscal_doc = json.loads(zf.read("oscal-assessment-results.json").decode("utf-8"))
    assert "assessment-results" in oscal_doc
    assert env.grc.validate_oscal(oscal_doc) == []

    # Verify ITIL/ISO 20000-1 workbook is valid XLSX
    wb_itil = load_workbook(io.BytesIO(zf.read("itil-iso20k-crosswalk.xlsx")))
    assert len(wb_itil.sheetnames) >= 1

    # Verify Crypto & At-Rest JSON includes posture
    crypto_doc = json.loads(zf.read("crypto-atrest-inventory.json").decode("utf-8"))
    assert crypto_doc["org_id"] == env.org_a
    assert "posture" in crypto_doc and "inventory" in crypto_doc["posture"]

    # Verify CP-9 strips host path to basename
    cp9_doc = json.loads(zf.read("cp9-restore-tests.json").decode("utf-8"))
    assert cp9_doc["runs"][0]["backup_name"] == "alpha-backup.tar.gz"


def test_ed25519_signing_and_cryptographic_verification(env, monkeypatch, tmp_path):
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    key_file = tmp_path / "bundle-ed25519.pem"
    key_file.write_text(priv_pem, encoding="utf-8")

    monkeypatch.delenv("MMIT_AUDIT_BUNDLE_ED25519_KEY_PEM", raising=False)
    monkeypatch.setenv("MMIT_AUDIT_BUNDLE_ED25519_KEY_FILE", str(key_file))

    st = env.audit_bundle.signing_status()
    assert st["configured"] is True
    assert len(st["fingerprint"]) == 32

    res = env.audit_bundle.build_audit_bundle(env.org_a, sections=["conmon", "poam"], actor="ab_isso", source="test")
    assert res["signed"] is True
    assert res["signer_fingerprint"] == st["fingerprint"]

    zf, manifest, sums_map = _verify_zip_integrity(res["zip_bytes"])
    assert "manifest.json.sig" in zf.namelist()
    assert "manifest.pub.pem" in zf.namelist()
    assert manifest["signed"] is True
    assert manifest["signer_algorithm"] == "Ed25519"

    manifest_bytes = zf.read("manifest.json")
    sig_bytes = zf.read("manifest.json.sig")
    pub_pem = zf.read("manifest.pub.pem")
    pub = serialization.load_pem_public_key(pub_pem)
    assert isinstance(pub, Ed25519PublicKey)
    # Must verify without raising
    pub.verify(sig_bytes, manifest_bytes)
    # Tampered manifest must fail verification
    with pytest.raises(Exception):
        pub.verify(sig_bytes, manifest_bytes + b"tampered")


def test_tenancy_isolation_formula_safety_and_zero_secrets(env, monkeypatch):
    monkeypatch.delenv("MMIT_AUDIT_BUNDLE_ED25519_KEY_PEM", raising=False)
    monkeypatch.delenv("MMIT_AUDIT_BUNDLE_ED25519_KEY_FILE", raising=False)

    res = env.audit_bundle.build_audit_bundle(env.org_a, actor="ab_isso", source="test")
    zf, _, _ = _verify_zip_integrity(res["zip_bytes"])

    # Scan all text/json/csv files for Org B markers and secret patterns
    for name in zf.namelist():
        if name.endswith((".json", ".csv")) or name == "SHA256SUMS":
            txt = zf.read(name).decode("utf-8", errors="replace")
            assert "BETA_ONLY_WEAKNESS_MARKER" not in txt, f"Org B POA&M leaked into {name}"
            assert "BETA_RESTORE_MARKER" not in txt, f"Org B restore test leaked into {name}"
            assert "BETA_AUTO_EVIDENCE_MARKER" not in txt, f"Org B auto-evidence leaked into {name}"
            assert "ghp_abcdefghijklmnopqrstuvwxyz1234" not in txt, f"GitHub token leaked into {name}"
            assert "superSecretTokenValue987654321" not in txt, f"Bearer token leaked into {name}"
            assert "mmit_pat_secretvalue123456" not in txt, f"MMIT PAT leaked into {name}"

    # Verify formula-injection neutralization in poam.csv
    csv_text = zf.read("poam.csv").decode("utf-8")
    rows = list(csv.reader(io.StringIO(csv_text)))
    assert len(rows) >= 2
    data_row = rows[1]
    assert data_row[2].startswith("'="), f"Expected formula neutralization on item_key: {data_row[2]}"
    assert data_row[4].startswith("'+"), f"Expected formula neutralization on weakness: {data_row[4]}"
    assert data_row[8].startswith("'@"), f"Expected formula neutralization on poc: {data_row[8]}"
    assert data_row[9].startswith("'-"), f"Expected formula neutralization on milestones: {data_row[9]}"

    # Verify formula-injection neutralization in poam.xlsx
    wb = load_workbook(io.BytesIO(zf.read("poam.xlsx")))
    ws = wb["Open POA&M"]
    xlsx_vals = [ws.cell(2, col).value for col in range(1, 13)]
    assert str(xlsx_vals[2]).startswith("'=")
    assert str(xlsx_vals[4]).startswith("'+")
    assert str(xlsx_vals[8]).startswith("'@")
    assert str(xlsx_vals[9]).startswith("'-")


def test_ui_rbac_csrf_csp_wcag_and_history(env):
    # Unprivileged role (Help Desk) blocked
    cl_hd = _login_client(env.app, "ab_helpdesk", env.pw)
    r_hd = cl_hd.get("/compliance/audit-bundle")
    assert r_hd.status_code == 403

    # Authorized ISSO can load UI -> strict CSP & WCAG
    cl_isso = _login_client(env.app, "ab_isso", env.pw)
    r_ui = cl_isso.get("/compliance/audit-bundle")
    assert r_ui.status_code == 200
    _assert_strict_csp_and_wcag(r_ui.text)
    assert "Assessor Audit Bundle Builder" in r_ui.text

    # Cross-org query on UI blocked
    r_xorg = cl_isso.get(f"/compliance/audit-bundle?org_id={env.org_b}")
    assert r_xorg.status_code == 403

    # CSRF enforced on POST /compliance/audit-bundle/build
    r_no_csrf = cl_isso.post(
        "/compliance/audit-bundle/build",
        data={"org_id": str(env.org_a), "sections": ["conmon"]},
    )
    assert r_no_csrf.status_code == 403

    # Valid CSRF POST downloads verifiable ZIP and persists history + audit log
    csrf = _extract_csrf(r_ui.text)
    assert csrf
    r_dl = cl_isso.post(
        "/compliance/audit-bundle/build",
        data={"org_id": str(env.org_a), "sections": ["conmon", "poam"], "csrf_token": csrf},
    )
    assert r_dl.status_code == 200
    assert r_dl.headers["content-type"].startswith("application/zip")
    assert "mmit-audit-bundle-org" in r_dl.headers.get("content-disposition", "")
    bundle_id = r_dl.headers.get("x-audit-bundle-id", "")
    assert bundle_id
    _verify_zip_integrity(r_dl.content)

    # Cross-org POST blocked
    r_xpost = cl_isso.post(
        "/compliance/audit-bundle/build",
        data={"org_id": str(env.org_b), "sections": ["conmon"], "csrf_token": csrf},
    )
    assert r_xpost.status_code == 403

    # Download history appears on page & audit log recorded
    r_ui2 = cl_isso.get("/compliance/audit-bundle")
    assert bundle_id in r_ui2.text
    with env.db.conn() as c:
        arow = c.execute("SELECT action FROM audit WHERE action LIKE ? ORDER BY id DESC LIMIT 1", (f"%{bundle_id}%",)).fetchone()
        assert arow is not None


def test_api_build_json_zip_list_and_tenancy(env):
    hdr_a = {"Authorization": f"Bearer {env.tok_a}"}
    hdr_wrong = {"Authorization": f"Bearer {env.tok_wrong_scope}"}

    # Wrong scope rejected
    r_sc = env.client.post("/api/v1/compliance/audit-bundle", headers=hdr_wrong, json={"sections": ["conmon"]})
    assert r_sc.status_code == 403

    # Cross-org POST rejected
    r_xorg = env.client.post("/api/v1/compliance/audit-bundle", headers=hdr_a, json={"org_id": env.org_b})
    assert r_xorg.status_code == 403

    # Invalid section -> 400
    r_bad = env.client.post("/api/v1/compliance/audit-bundle", headers=hdr_a, json={"sections": ["not_a_section"]})
    assert r_bad.status_code == 400

    # POST JSON metadata
    r_json = env.client.post("/api/v1/compliance/audit-bundle", headers=hdr_a, json={"sections": ["conmon", "oscal_ar"]})
    assert r_json.status_code == 200, r_json.text
    assert r_json.headers.get("x-api-version") == "1"
    assert r_json.headers.get("x-request-id")
    body = r_json.json()
    assert body["org_id"] == env.org_a
    assert body["bundle_id"].startswith(f"ab-{env.org_a}-")
    assert body["artifact_count"] == 3  # conmon json + pdf + oscal_ar
    assert "manifest" in body and "sha256sums" in body and len(body["bundle_sha256"]) == 64

    # POST ?format=zip streams ZIP directly
    r_zip = env.client.post("/api/v1/compliance/audit-bundle?format=zip", headers=hdr_a, json={"sections": ["poam"]})
    assert r_zip.status_code == 200
    assert r_zip.headers.get("x-api-version") == "1"
    assert r_zip.headers.get("x-request-id")
    assert r_zip.headers["content-type"].startswith("application/zip")
    _verify_zip_integrity(r_zip.content)

    # POST Accept: application/zip streams ZIP directly
    r_zip2 = env.client.post(
        "/api/v1/compliance/audit-bundle",
        headers={**hdr_a, "Accept": "application/zip"},
        json={"sections": ["cp9_restore"]},
    )
    assert r_zip2.status_code == 200
    assert r_zip2.headers["content-type"].startswith("application/zip")
    _verify_zip_integrity(r_zip2.content)

    # GET /api/v1/compliance/audit-bundle pagination + summary + tenancy
    r_list = env.client.get("/api/v1/compliance/audit-bundle?limit=5", headers=hdr_a)
    assert r_list.status_code == 200, r_list.text
    assert r_list.headers.get("x-api-version") == "1"
    assert r_list.headers.get("x-request-id")
    data = r_list.json()
    assert "items" in data and "summary" in data and "count" in data and "total" in data
    assert data["summary"]["total_runs"] >= 3
    assert all(it["org_id"] == env.org_a for it in data["items"])

    # Cross-org GET rejected
    r_list_x = env.client.get(f"/api/v1/compliance/audit-bundle?org_id={env.org_b}", headers=hdr_a)
    assert r_list_x.status_code == 403

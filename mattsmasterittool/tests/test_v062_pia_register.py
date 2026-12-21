"""Comprehensive test suite for Privacy Impact Assessment (PIA) & PII/CUI Data Inventory Register (NIST PT-2 / RA-8, 0.62.0-beta.1)."""
from __future__ import annotations

import atexit
import csv
import datetime as dt
import hashlib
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


def _make_token(client, db, name: str, org_id: int, scopes: str, created_by: str = "pia-api-test") -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, created_by, db.now()),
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
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    if m:
        return m.group(1)
    m2 = re.search(r'name="csrf-token"\s+content="([^"]+)"', html)
    return m2.group(1) if m2 else ""


def _assert_strict_csp_and_wcag(html: str) -> None:
    assert "style=" not in html.lower(), "Inline style= attribute forbidden under strict CSP"
    assert not re.search(r"<script(?![^>]*\b(?:src|nonce)=)[^>]*>", html, re.I), "Un-nonced inline <script> forbidden"
    ths = re.findall(r"<th\b[^>]*>", html, re.I)
    assert ths, "Expected at least one <th> table header"
    for th in ths:
        assert 'scope="col"' in th or "scope='col'" in th, f"Missing scope='col' on {th}"


@pytest.fixture(scope="module")
def env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit-v062-pia-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import pia_register
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    ts = db.now()
    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(1, 'Org Alpha', ?)", (ts,))
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(2, 'Org Beta', ?)", (ts,))

        users_seed = [
            ("pia_isso1", "IssoPass1!23", "Alpha ISSO 1", "ISSO", 0),
            ("pia_isso1b", "IssoPass1b!23", "Alpha ISSO 2", "ISSO", 0),
            ("pia_auditor1", "AudPass1!23", "Alpha Auditor", "Auditor", 0),
            ("pia_helpdesk1", "HelpPass1!23", "Alpha Helpdesk", "Help Desk", 0),
            ("pia_isso2", "IssoPass2!23", "Beta ISSO", "ISSO", 0),
        ]
        for uname, pw, name, grp, pa in users_seed:
            c.execute("DELETE FROM users WHERE username=?", (uname,))
            c.execute(
                "INSERT INTO users(username, pw_hash, name, email, groups, source, platform_admin, active) "
                "VALUES(?,?,?,?,?,'local',?,1)",
                (uname, db.hashpw(pw), name, f"{uname}@example.local", grp, pa),
            )

        c.execute("DELETE FROM org_members WHERE username LIKE 'pia_%'")
        for uname, oid, role in [
            ("pia_isso1", 1, "isso"),
            ("pia_isso1b", 1, "isso"),
            ("pia_auditor1", 1, "readonly"),
            ("pia_helpdesk1", 1, "operator"),
            ("pia_isso2", 2, "isso"),
        ]:
            c.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (uname, oid, role))

        c.execute("DELETE FROM pia_review_events")
        c.execute("DELETE FROM pia_records")

    pia_register.migrate()

    cl_isso1 = _login_client(main_mod.app, "pia_isso1", "IssoPass1!23")
    cl_isso1b = _login_client(main_mod.app, "pia_isso1b", "IssoPass1b!23")
    cl_auditor1 = _login_client(main_mod.app, "pia_auditor1", "AudPass1!23")
    cl_helpdesk1 = _login_client(main_mod.app, "pia_helpdesk1", "HelpPass1!23")
    cl_isso2 = _login_client(main_mod.app, "pia_isso2", "IssoPass2!23")

    tok_org1_rw = _make_token(client, db, "pia_org1_rw", 1, "compliance:read compliance:write", "pia_isso1")
    tok_org1_ro = _make_token(client, db, "pia_org1_ro", 1, "compliance:read", "pia_auditor1")
    tok_org2_rw = _make_token(client, db, "pia_org2_rw", 2, "compliance:read compliance:write", "pia_isso2")
    tok_no_scope = _make_token(client, db, "pia_no_scope", 1, "assets:read", "pia_isso1")

    yield {
        "app": main_mod.app,
        "client": client,
        "db": db,
        "pia": pia_register,
        "cl_isso1": cl_isso1,
        "cl_isso1b": cl_isso1b,
        "cl_auditor1": cl_auditor1,
        "cl_helpdesk1": cl_helpdesk1,
        "cl_isso2": cl_isso2,
        "tok_org1_rw": tok_org1_rw,
        "tok_org1_ro": tok_org1_ro,
        "tok_org2_rw": tok_org2_rw,
        "tok_no_scope": tok_no_scope,
    }
    client.__exit__(None, None, None)


def test_review_buckets_and_encryption_gap_detection(env):
    pia = env["pia"]
    ref = dt.date(2026, 12, 20)
    assert pia.classify_review_due("2026-12-19", as_of_date=ref) == ("overdue", -1)
    assert pia.classify_review_due("2026-12-20", as_of_date=ref) == ("due_30d", 0)
    assert pia.classify_review_due("2027-01-19", as_of_date=ref) == ("due_30d", 30)
    assert pia.classify_review_due("2027-01-20", as_of_date=ref) == ("due_90d", 31)
    assert pia.classify_review_due("2027-03-20", as_of_date=ref) == ("due_90d", 90)
    assert pia.classify_review_due("2027-03-21", as_of_date=ref) == ("current", 91)

    assert pia.has_encryption_gap("yes", "yes", "PII,CUI") is False
    assert pia.has_encryption_gap("partial", "yes", "PII") is True
    assert pia.has_encryption_gap("yes", "no", "PHI") is True
    assert pia.has_encryption_gap("no", "no", "FTI,PCI") is True


def test_creation_validation_csp_wcag_and_csrf(env):
    cl = env["cl_isso1"]
    r = cl.get("/compliance/pia-register?org_id=1")
    assert r.status_code == 200
    _assert_strict_csp_and_wcag(r.text)
    csrf = _extract_csrf(r.text)
    assert csrf

    due_ok = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=180)).isoformat()

    # Missing CSRF rejected
    r_nocsrf = cl.post(
        "/compliance/pia-register/create",
        data={
            "org_id": "1",
            "system_name": "No CSRF System",
            "data_classes": ["PII"],
            "retention_days": "365",
            "next_review_due": due_ok,
        },
        follow_redirects=False,
    )
    assert r_nocsrf.status_code == 403

    # Blank system_name -> 400
    r_blank = cl.post(
        "/compliance/pia-register/create",
        data={
            "csrf_token": csrf,
            "org_id": "1",
            "system_name": "   ",
            "data_classes": ["PII"],
            "retention_days": "365",
            "next_review_due": due_ok,
        },
        follow_redirects=False,
    )
    assert r_blank.status_code == 400

    # No regulated data_classes -> 400
    r_nodc = cl.post(
        "/compliance/pia-register/create",
        data={
            "csrf_token": csrf,
            "org_id": "1",
            "system_name": "Unclassified App",
            "retention_days": "365",
            "next_review_due": due_ok,
        },
        follow_redirects=False,
    )
    assert r_nodc.status_code == 400

    # Non-positive retention_days -> 400
    r_ret = cl.post(
        "/compliance/pia-register/create",
        data={
            "csrf_token": csrf,
            "org_id": "1",
            "system_name": "Bad Retention App",
            "data_classes": ["CUI"],
            "retention_days": "0",
            "next_review_due": due_ok,
        },
        follow_redirects=False,
    )
    assert r_ret.status_code == 400

    # Valid creation with multiple regulated classes
    r_ok = cl.post(
        "/compliance/pia-register/create",
        data={
            "csrf_token": csrf,
            "org_id": "1",
            "system_name": "HR Payroll & Benefits Portal",
            "data_owner": "Director of HR",
            "data_classes": ["PII", "PHI", "CUI"],
            "lawful_authority": "5 U.S.C. 301 / Employment Contract",
            "collection_purpose": "Employee payroll, tax withholding, and health benefits administration",
            "data_subjects": "Employees, contractors, dependents",
            "retention_days": "2555",
            "disposal_method": "NIST SP 800-88 cryptographic erasure",
            "encryption_at_rest": "yes",
            "encryption_in_transit": "yes",
            "third_party_sharing": "1",
            "privacy_risk_level": "high",
            "mitigations": "FIPS 140-3 AES-256, TLS 1.3, RBAC least privilege",
            "next_review_due": due_ok,
            "status": "in_review",
        },
        follow_redirects=False,
    )
    assert r_ok.status_code == 303
    assert "pia_id=" in r_ok.headers["location"]

    # Render page with data & verify CSP + WCAG again
    r_page = cl.get("/compliance/pia-register?org_id=1")
    assert r_page.status_code == 200
    assert "HR Payroll &amp; Benefits Portal" in r_page.text
    assert "CUI,PHI,PII" in r_page.text
    _assert_strict_csp_and_wcag(r_page.text)


def test_strict_sod_and_pt2_ra8_evidence_emission(env):
    db = env["db"]
    cl_sub = env["cl_isso1"]
    cl_rev = env["cl_isso1b"]

    with db.conn() as c:
        row = c.execute(
            "SELECT id, pia_code, submitted_by FROM pia_records WHERE org_id=1 ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row is not None
    pid = int(row["id"])
    assert row["submitted_by"] == "pia_isso1"

    # Submitter attempts to self-approve -> MUST be rejected with HTTP 403 + audit log!
    r_sub_page = cl_sub.get(f"/compliance/pia-register?org_id=1&pia_id={pid}")
    csrf_sub = _extract_csrf(r_sub_page.text)
    r_self = cl_sub.post(
        f"/compliance/pia-register/{pid}/decide",
        data={
            "csrf_token": csrf_sub,
            "org_id": "1",
            "decision": "approved",
            "decision_rationale": "Attempting self-approval",
        },
        follow_redirects=False,
    )
    assert r_self.status_code == 403, r_self.text

    with db.conn() as c:
        aud = c.execute(
            "SELECT action, target FROM audit WHERE action='compliance.pia_register.sod_violation' ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert aud is not None

    # Independent reviewer approves -> succeeds and emits PT-2 / RA-8 evidence
    r_rev_page = cl_rev.get(f"/compliance/pia-register?org_id=1&pia_id={pid}")
    csrf_rev = _extract_csrf(r_rev_page.text)
    r_app = cl_rev.post(
        f"/compliance/pia-register/{pid}/decide",
        data={
            "csrf_token": csrf_rev,
            "org_id": "1",
            "decision": "approved",
            "decision_rationale": "Verified PT-2 lawful authority and RA-8 safeguards independently",
        },
        follow_redirects=False,
    )
    assert r_app.status_code == 303, r_app.text

    with db.conn() as c:
        updated = c.execute("SELECT * FROM pia_records WHERE id=?", (pid,)).fetchone()
        assert updated["status"] == "approved"
        assert updated["decided_by"] == "pia_isso1b"
        assert updated["evidence_artifact_id"] is not None
        assert len(updated["report_sha256"]) == 64

        art = c.execute(
            "SELECT id, sha256, org_id FROM evidence_vault_artifacts WHERE id=?",
            (updated["evidence_artifact_id"],),
        ).fetchone()
        assert art is not None
        assert int(art["org_id"]) == 1
        assert art["sha256"] == updated["report_sha256"]

        links = c.execute(
            "SELECT framework_key, control_id FROM evidence_vault_links WHERE artifact_id=?",
            (updated["evidence_artifact_id"],),
        ).fetchall()
        ctrl_ids = {l["control_id"] for l in links if l["framework_key"] == "nist-800-53"}
        assert {"PT-2", "RA-8"}.issubset(ctrl_ids), f"Expected PT-2 & RA-8 links, got {ctrl_ids}"

        ev = c.execute(
            "SELECT event_type, sha256 FROM auto_evidence_events WHERE org_id=1 AND event_type='pia_assessment' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert ev is not None
        assert ev["sha256"] == updated["report_sha256"]


def test_encryption_gap_overdue_and_idempotent_poam_promotion(env):
    pia = env["pia"]
    db = env["db"]
    cl = env["cl_isso1"]

    past_due = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=12)).isoformat()
    gap_rec, _ = pia.create_pia_record(
        1,
        system_name="Legacy Tax Archive",
        data_owner="Finance Ops",
        data_classes=["FTI", "PCI"],
        retention_days=1825,
        encryption_at_rest="partial",
        encryption_in_transit="no",
        privacy_risk_level="medium",
        next_review_due=past_due,
        submitted_by="pia_isso1",
    )
    assert gap_rec["encryption_gap"] is True
    assert gap_rec["review_bucket"] == "overdue"

    r_page = cl.get(f"/compliance/pia-register?org_id=1&pia_id={gap_rec['id']}")
    csrf = _extract_csrf(r_page.text)

    # First promotion creates a POA&M item
    r_p1 = cl.post(
        f"/compliance/pia-register/{gap_rec['id']}/promote-poam",
        data={"csrf_token": csrf, "org_id": "1"},
        follow_redirects=False,
    )
    assert r_p1.status_code == 303

    with db.conn() as c:
        row1 = c.execute("SELECT linked_poam_id FROM pia_records WHERE id=?", (gap_rec["id"],)).fetchone()
        poam_id_1 = int(row1["linked_poam_id"])
        poam_row = c.execute("SELECT org_id, security_control, risk_level FROM poam_items WHERE id=?", (poam_id_1,)).fetchone()
        assert int(poam_row["org_id"]) == 1
        assert "PT-2" in poam_row["security_control"]
        assert "RA-8" in poam_row["security_control"]

    # Second promotion is idempotent (same POA&M ID, no duplicate)
    r_p2 = cl.post(
        f"/compliance/pia-register/{gap_rec['id']}/promote-poam",
        data={"csrf_token": csrf, "org_id": "1"},
        follow_redirects=False,
    )
    assert r_p2.status_code == 303
    with db.conn() as c:
        row2 = c.execute("SELECT linked_poam_id FROM pia_records WHERE id=?", (gap_rec["id"],)).fetchone()
        assert int(row2["linked_poam_id"]) == poam_id_1


def test_exports_csv_formula_safety_json_sha256_and_pdf(env):
    pia = env["pia"]
    cl = env["cl_isso1"]

    # Insert a formula-injection payload in system_name and mitigations
    inj, _ = pia.create_pia_record(
        1,
        system_name="=CMD|' /C calc'!A0",
        data_owner="+OWNER",
        data_classes=["PII"],
        retention_days=90,
        mitigations="@SUM(1,2)",
        submitted_by="pia_isso1",
    )

    # CSV export neutralizes dangerous prefixes
    r_csv = cl.get("/compliance/pia-register/export.csv?org_id=1")
    assert r_csv.status_code == 200
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    inj_rows = [r for r in rows if r["pia_code"] == inj["pia_code"]]
    assert len(inj_rows) == 1
    assert inj_rows[0]["system_name"].startswith("'=")
    assert inj_rows[0]["data_owner"].startswith("'+")
    assert inj_rows[0]["mitigations"].startswith("'@")

    # JSON export has verifiable deterministic report_sha256
    r_json = cl.get("/compliance/pia-register/export.json?org_id=1")
    assert r_json.status_code == 200
    body = r_json.json()
    assert body["schema"] == "mmit.pia_register.v1"
    assert body["nist_controls"] == ["PT-2", "RA-8"]
    reported_sha = body.pop("report_sha256")
    expected_sha = hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert reported_sha == expected_sha

    # Offline ReportLab PDF export
    r_pdf = cl.get(f"/compliance/pia-register/{inj['id']}/report.pdf?org_id=1")
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"].startswith("application/pdf")
    assert r_pdf.content.startswith(b"%PDF-")


def test_rbac_and_strict_org_tenancy_isolation(env):
    pia = env["pia"]
    cl_isso1 = env["cl_isso1"]
    cl_aud1 = env["cl_auditor1"]
    cl_hd1 = env["cl_helpdesk1"]
    cl_isso2 = env["cl_isso2"]

    # Create Org 2 PIA record
    org2_rec, _ = pia.create_pia_record(
        2,
        system_name="Beta Secret CUI Vault",
        data_classes=["CUI", "PHI"],
        retention_days=365,
        submitted_by="pia_isso2",
    )

    # Help Desk has no access -> 403
    assert cl_hd1.get("/compliance/pia-register?org_id=1").status_code == 403

    # Auditor can read Org 1, cannot write
    r_aud = cl_aud1.get("/compliance/pia-register?org_id=1")
    assert r_aud.status_code == 200
    csrf_aud = _extract_csrf(r_aud.text)
    assert cl_aud1.post(
        "/compliance/pia-register/create",
        data={"csrf_token": csrf_aud, "org_id": "1", "system_name": "Nope", "data_classes": ["PII"]},
        follow_redirects=False,
    ).status_code == 403

    # Org 1 ISSO cannot read Org 2 UI, CSV, JSON, PDF, or decide Org 2 PIA
    assert cl_isso1.get("/compliance/pia-register?org_id=2").status_code == 403
    assert cl_isso1.get("/compliance/pia-register/export.csv?org_id=2").status_code == 403
    assert cl_isso1.get("/compliance/pia-register/export.json?org_id=2").status_code == 403
    assert cl_isso1.get(f"/compliance/pia-register/{org2_rec['id']}/report.pdf?org_id=1").status_code == 404

    r_o1 = cl_isso1.get("/compliance/pia-register?org_id=1")
    assert "Beta Secret CUI Vault" not in r_o1.text
    csrf_o1 = _extract_csrf(r_o1.text)
    assert cl_isso1.post(
        f"/compliance/pia-register/{org2_rec['id']}/decide",
        data={"csrf_token": csrf_o1, "org_id": "1", "decision": "rejected", "decision_rationale": "cross-org"},
        follow_redirects=False,
    ).status_code == 404

    # Org 2 ISSO sees Org 2 record only
    r_o2 = cl_isso2.get("/compliance/pia-register?org_id=2")
    assert r_o2.status_code == 200
    assert "Beta Secret CUI Vault" in r_o2.text
    assert "Legacy Tax Archive" not in r_o2.text


def test_rest_api_v1_list_create_idempotency_scope_and_human_guard(env):
    client = env["client"]
    tok_rw = env["tok_org1_rw"]
    tok_ro = env["tok_org1_ro"]
    tok_org2 = env["tok_org2_rw"]
    tok_no = env["tok_no_scope"]

    # Missing scope -> 403
    r_ns = client.get("/api/v1/compliance/pia-register", headers={"Authorization": f"Bearer {tok_no}"})
    assert r_ns.status_code == 403

    # GET list with summary + headers
    r_list = client.get("/api/v1/compliance/pia-register", headers={"Authorization": f"Bearer {tok_ro}"})
    assert r_list.status_code == 200, r_list.text
    assert r_list.headers.get("X-API-Version") == "1"
    assert r_list.headers.get("X-Request-Id")
    body = r_list.json()
    assert "items" in body and "summary" in body
    assert body["summary"]["total"] >= 1
    assert "by_data_class" in body["summary"]
    assert "encryption_gaps" in body["summary"]
    assert "evidence_emitted" in body["summary"]
    assert all(int(it["org_id"]) == 1 for it in body["items"])

    # Cross-org GET -> 403
    r_xorg = client.get("/api/v1/compliance/pia-register?org_id=2", headers={"Authorization": f"Bearer {tok_ro}"})
    assert r_xorg.status_code == 403

    # Read-only token cannot POST -> 403
    r_ro_post = client.post(
        "/api/v1/compliance/pia-register",
        headers={"Authorization": f"Bearer {tok_ro}", "Idempotency-Key": "pia-ro-test-0001"},
        json={"system_name": "Should Fail", "data_classes": ["PII"], "retention_days": 365},
    )
    assert r_ro_post.status_code == 403

    # Human-in-UI approval guard: status='approved' or action='approve' -> 403 human_approval_required
    r_guard1 = client.post(
        "/api/v1/compliance/pia-register",
        headers={"Authorization": f"Bearer {tok_rw}", "Idempotency-Key": "pia-guard-0001"},
        json={"system_name": "Self Approve Attempt", "data_classes": ["PII"], "status": "approved"},
    )
    assert r_guard1.status_code == 403
    assert r_guard1.json().get("error", {}).get("code") == "human_approval_required"

    r_guard2 = client.post(
        "/api/v1/compliance/pia-register",
        headers={"Authorization": f"Bearer {tok_rw}", "Idempotency-Key": "pia-guard-0002"},
        json={"system_name": "Action Approve Attempt", "data_classes": ["CUI"], "action": "approve"},
    )
    assert r_guard2.status_code == 403
    assert r_guard2.json().get("error", {}).get("code") == "human_approval_required"

    # Valid POST + Idempotency-Key replay
    idem = "pia-api-create-key-0001"
    due_30 = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=15)).isoformat()
    payload = {
        "system_name": "Customer Billing Engine",
        "data_owner": "Billing Lead",
        "data_classes": ["PCI", "PII"],
        "lawful_authority": "Contractual necessity",
        "retention_days": 730,
        "encryption_at_rest": "yes",
        "encryption_in_transit": "partial",
        "next_review_due": due_30,
    }
    r_c1 = client.post(
        "/api/v1/compliance/pia-register",
        headers={"Authorization": f"Bearer {tok_rw}", "Idempotency-Key": idem},
        json=payload,
    )
    assert r_c1.status_code == 201, r_c1.text
    j1 = r_c1.json()
    assert j1["replayed"] is False
    assert j1["item"]["data_classes"] == "PCI,PII"
    assert j1["item"]["encryption_gap"] is True
    assert j1["item"]["review_bucket"] == "due_30d"

    r_c2 = client.post(
        "/api/v1/compliance/pia-register",
        headers={"Authorization": f"Bearer {tok_rw}", "Idempotency-Key": idem},
        json=payload,
    )
    assert r_c2.status_code == 200, r_c2.text
    j2 = r_c2.json()
    assert j2["replayed"] is True
    assert j2["item"]["id"] == j1["item"]["id"]

    # Org 2 token only sees Org 2 items
    r_o2 = client.get("/api/v1/compliance/pia-register", headers={"Authorization": f"Bearer {tok_org2}"})
    assert r_o2.status_code == 200
    assert all(int(it["org_id"]) == 2 for it in r_o2.json()["items"])

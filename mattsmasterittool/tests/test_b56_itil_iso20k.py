"""Comprehensive test suite for B-56 (ITIL 4 Practice Mapping & ISO/IEC 20000-1 Clause Drill-Down).

Own isolated temp DB, IDs-and-crosswalks-only verification (zero bundled licensed prose),
formula-safe XLSX/PDF/CSV exports, strict org isolation, RBAC, strict-CSP/WCAG HTML checks,
and /api/v1/compliance/itil-iso20k contract verification.
"""
from __future__ import annotations

import csv
import io
import os
import re
import shutil
import sys
import tempfile
import zipfile

import openpyxl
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
            (org_id, name, cid, db.hashpw(sec), scopes, "b56-test", db.now()),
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
    r2 = cl.get("/compliance/itil-iso20k")
    m2 = re.search(r'name="csrf-token" content="([^"]+)"', r2.text)
    csrf2 = m2.group(1) if m2 else ""
    return cl, csrf2


@pytest.fixture(scope="module")
def env_app():
    tmpdir = tempfile.mkdtemp(prefix="mmit-b56-")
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
    from app.p4 import itil_iso20k

    with TestClient(app) as client:
        with db.conn() as c:
            if not c.execute("SELECT 1 FROM orgs WHERE id=1").fetchone():
                c.execute("INSERT INTO orgs(id, name) VALUES(1, 'Alpha Service Org')")
            if not c.execute("SELECT 1 FROM orgs WHERE id=2").fetchone():
                c.execute("INSERT INTO orgs(id, name) VALUES(2, 'Beta Service Org')")

            pw = db.hashpw("TestPass!2026LongEnough")
            users_spec = [
                ("b56_org1_isso", "Org1 ISSO", "ISSO", 0, 1, "isso"),
                ("b56_org1_auditor", "Org1 Auditor", "Auditor", 0, 1, "readonly"),
                ("b56_org2_isso", "Org2 ISSO", "ISSO", 0, 2, "isso"),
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

        tok_org1_read = _make_token(client, db, "b56-org1-read", 1, "compliance:read")
        tok_org1_wrong_scope = _make_token(client, db, "b56-org1-assets", 1, "assets:read")
        tok_org2_read = _make_token(client, db, "b56-org2-read", 2, "compliance:read")

        yield {
            "tmpdir": tmpdir,
            "client": client,
            "app": app,
            "db": db,
            "mod": itil_iso20k,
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


def test_catalog_has_ids_and_labels_only_no_licensed_prose(env_app):
    mod = env_app["mod"]
    assert len(mod.ITIL4_PRACTICES) >= 18
    assert len(mod.ISO20K_CLAUSES) >= 30
    for item in mod.ITIL4_PRACTICES + mod.ISO20K_CLAUSES:
        assert len(item["title"]) <= 90, f"Title unexpectedly long: {item['title']}"
        assert item["mmit_modules"], f"Missing MMIT module crosswalk on {item['code']}"
        assert item["nist_controls"], f"Missing NIST control tags on {item['code']}"


def test_ui_page_drilldown_and_csp_accessibility(env_app):
    cl, _ = _login_client(env_app["app"], "b56_org1_isso", env_app["pw"])

    for path in (
        "/compliance/itil-iso20k",
        "/compliance/itil-iso20k?framework=itil4&q=Incident",
        "/compliance/itil-iso20k/clause/8.6.1",
        "/compliance/itil-iso20k/clause/ITIL4-INC",
    ):
        r = cl.get(path)
        assert r.status_code == 200, f"GET {path} failed: {r.status_code}"
        html = r.text
        # Strict CSP: zero inline style= attributes and zero inline <script> blocks
        assert 'style="' not in html and "style='" not in html, f"Inline style found on {path}"
        unnonced_scripts = re.findall(r"<script(?![^>]*\b(?:src|nonce)=)[^>]*>", html, flags=re.IGNORECASE)
        assert not unnonced_scripts, f"Un-nonced inline <script> found on {path}: {unnonced_scripts}"
        # WCAG 2.1 AA: every <th> has scope="col"
        ths = re.findall(r"<th\b[^>]*>", html, flags=re.IGNORECASE)
        assert ths, f"Expected table headers on {path}"
        for th in ths:
            assert 'scope="col"' in th, f"Missing scope=col on <th> in {path}: {th}"
        # Zero internal backlog IDs in visible content
        assert not re.search(r"\b(?:B-\d{2,3}|E-\d{2}|RS-\d{3})\b", html), f"Internal ID leaked on {path}"

    # Unknown / invalid clause returns 404
    assert cl.get("/compliance/itil-iso20k/clause/99.99").status_code == 404
    assert cl.get("/compliance/itil-iso20k/clause/bad$code").status_code == 404


def test_org_isolation_and_rbac_on_assessments(env_app):
    cl_org1, csrf1 = _login_client(env_app["app"], "b56_org1_isso", env_app["pw"])
    cl_auditor, csrf_aud = _login_client(env_app["app"], "b56_org1_auditor", env_app["pw"])
    cl_org2, csrf2 = _login_client(env_app["app"], "b56_org2_isso", env_app["pw"])

    # Auditor (read-only) can view page & drill-down, but cannot save assessments
    assert cl_auditor.get("/compliance/itil-iso20k").status_code == 200
    assert cl_auditor.get("/compliance/itil-iso20k/clause/8.6.1").status_code == 200
    r_deny = cl_auditor.post(
        "/compliance/itil-iso20k/assess",
        data={
            "csrf_token": csrf_aud,
            "framework": "iso20000-1",
            "item_code": "8.6.1",
            "status_override": "evidenced",
            "owner_group": "Audit",
            "auditor_notes": "Should be rejected",
        },
        follow_redirects=False,
    )
    assert r_deny.status_code == 403

    # Org 1 ISSO saves an assessment containing a formula-injection payload
    payload_note = "=CMD|'/C calc'!A0 Org1-Only-Secret-Note"
    r_save1 = cl_org1.post(
        "/compliance/itil-iso20k/assess",
        data={
            "csrf_token": csrf1,
            "framework": "iso20000-1",
            "item_code": "8.6.1",
            "status_override": "evidenced",
            "owner_group": "Alpha Incident Team",
            "auditor_notes": payload_note,
        },
        follow_redirects=False,
    )
    assert r_save1.status_code in (302, 303)

    # Org 1 sees its own note and override
    r_o1 = cl_org1.get("/compliance/itil-iso20k/clause/8.6.1")
    assert r_o1.status_code == 200
    assert "Org1-Only-Secret-Note" in r_o1.text
    assert "Alpha Incident Team" in r_o1.text

    # Org 2 MUST NOT see Org 1's note or owner group
    r_o2 = cl_org2.get("/compliance/itil-iso20k/clause/8.6.1")
    assert r_o2.status_code == 200
    assert "Org1-Only-Secret-Note" not in r_o2.text
    assert "Alpha Incident Team" not in r_o2.text

    # Org 2 saves its own note independently
    r_save2 = cl_org2.post(
        "/compliance/itil-iso20k/assess",
        data={
            "csrf_token": csrf2,
            "framework": "iso20000-1",
            "item_code": "8.6.1",
            "status_override": "partial",
            "owner_group": "Beta Incident Team",
            "auditor_notes": "Org2-Independent-Note",
        },
        follow_redirects=False,
    )
    assert r_save2.status_code in (302, 303)
    assert "Org2-Independent-Note" not in cl_org1.get("/compliance/itil-iso20k/clause/8.6.1").text


def test_formula_safe_xlsx_pdf_and_csv_exports(env_app):
    cl_org1, _ = _login_client(env_app["app"], "b56_org1_isso", env_app["pw"])

    # 1. XLSX export: valid ZIP/OOXML, 3 sheets, formula payload safely escaped
    rx = cl_org1.get("/compliance/itil-iso20k/export.xlsx")
    assert rx.status_code == 200
    assert "spreadsheetml.sheet" in rx.headers.get("content-type", "")
    assert zipfile.is_zipfile(io.BytesIO(rx.content))
    wb = openpyxl.load_workbook(io.BytesIO(rx.content), data_only=False)
    assert wb.sheetnames == ["Summary", "ITIL4_Practices", "ISO20000_1_Clauses"]
    ws_iso = wb["ISO20000_1_Clauses"]
    found_escaped = False
    for row in ws_iso.iter_rows(values_only=True):
        if row and row[0] == "8.6.1":
            notes_val = str(row[12] or "")
            assert notes_val.startswith("'=CMD|"), f"Formula injection NOT escaped in XLSX: {notes_val!r}"
            found_escaped = True
    assert found_escaped, "Clause 8.6.1 row not found in ISO20000_1_Clauses sheet"

    # 2. CSV export: formula payload safely escaped
    rc = cl_org1.get("/compliance/itil-iso20k/export.csv")
    assert rc.status_code == 200
    assert "text/csv" in rc.headers.get("content-type", "")
    rows = list(csv.DictReader(io.StringIO(rc.text)))
    row_861 = next((r for r in rows if r["framework"] == "iso20000-1" and r["code"] == "8.6.1"), None)
    assert row_861 is not None
    assert row_861["auditor_notes"].startswith("'=CMD|"), f"Formula injection NOT escaped in CSV: {row_861['auditor_notes']!r}"

    # 3. PDF export: valid %PDF- bytes
    rp = cl_org1.get("/compliance/itil-iso20k/export.pdf")
    assert rp.status_code == 200
    assert "application/pdf" in rp.headers.get("content-type", "")
    assert rp.content.startswith(b"%PDF-")
    assert len(rp.content) > 1500


def test_api_v1_compliance_itil_iso20k(env_app):
    client = env_app["client"]
    tok1 = env_app["tok_org1_read"]
    tok_wrong = env_app["tok_org1_wrong_scope"]
    tok2 = env_app["tok_org2_read"]

    # 401 with ErrorEnvelope when unauthenticated
    r401 = client.get("/api/v1/compliance/itil-iso20k")
    assert r401.status_code == 401
    assert r401.headers.get("X-API-Version") == "1"
    assert r401.headers.get("X-Request-Id")
    body401 = r401.json()
    assert "error" in body401 and body401["error"].get("code") and body401["error"].get("request_id")

    # 403 when token lacks compliance:read scope
    r403 = client.get("/api/v1/compliance/itil-iso20k", headers={"Authorization": f"Bearer {tok_wrong}"})
    assert r403.status_code == 403

    # 200 full list with summary & headers
    r200 = client.get("/api/v1/compliance/itil-iso20k", headers={"Authorization": f"Bearer {tok1}"})
    assert r200.status_code == 200, r200.text
    assert r200.headers.get("X-API-Version") == "1"
    assert r200.headers.get("X-Request-Id")
    assert int(r200.headers.get("X-Total-Count", "0")) >= 50
    data = r200.json()
    assert "items" in data and "summary" in data
    assert data["summary"]["org_id"] == 1
    assert data["summary"]["itil4"]["total"] >= 18
    assert data["summary"]["iso20000_1"]["total"] >= 30

    # Filter by framework=itil4
    r_itil = client.get("/api/v1/compliance/itil-iso20k?framework=itil4", headers={"Authorization": f"Bearer {tok1}"})
    assert r_itil.status_code == 200
    assert all(it["framework"] == "itil4" for it in r_itil.json()["items"])

    # Filter by framework=iso20000-1 & status=evidenced & pagination
    r_page = client.get(
        "/api/v1/compliance/itil-iso20k?framework=iso20000-1&limit=5&page=1",
        headers={"Authorization": f"Bearer {tok1}"},
    )
    assert r_page.status_code == 200
    pj = r_page.json()
    assert len(pj["items"]) == 5
    assert pj["next_page"] == 2
    assert 'rel="next"' in r_page.headers.get("Link", "")

    # Invalid filter values return 400
    assert client.get(
        "/api/v1/compliance/itil-iso20k?framework=invalid",
        headers={"Authorization": f"Bearer {tok1}"},
    ).status_code == 400
    assert client.get(
        "/api/v1/compliance/itil-iso20k?status=bogus",
        headers={"Authorization": f"Bearer {tok1}"},
    ).status_code == 400

    # Cross-org isolation via API: Org 1 token cannot request org_id=2
    assert client.get(
        "/api/v1/compliance/itil-iso20k?org_id=2",
        headers={"Authorization": f"Bearer {tok1}"},
    ).status_code == 403

    # Org 2 token sees Org 2 assessment, not Org 1's
    r_o2 = client.get(
        "/api/v1/compliance/itil-iso20k?framework=iso20000-1&q=8.6.1",
        headers={"Authorization": f"Bearer {tok2}"},
    )
    assert r_o2.status_code == 200
    it_861 = next((x for x in r_o2.json()["items"] if x["code"] == "8.6.1"), None)
    assert it_861 is not None
    assert "Org2-Independent-Note" in it_861["auditor_notes"]
    assert "Org1-Only-Secret-Note" not in it_861["auditor_notes"]


def test_template_source_zero_inline_script_or_style():
    tpl = open(os.path.join(ROOT, "app", "templates", "itil_iso20k.html"), encoding="utf-8").read()
    assert "<script" not in tpl.lower(), "Template must not contain any <script> tags"
    assert "style=" not in tpl.lower(), "Template must not contain any inline style= attributes"

"""Comprehensive test suite for E-03 (RFP Shred, Compliance Matrix & Proposal Workflow)
and E-04 (Proposal Content Library: Boilerplate, Past Performance, Resumes & Key Personnel).

Uses only fictional fixtures ("Example Prime LLC", RFC 5737 documentation addresses, synthetic 12-page RFP).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import io
import json
import os
import shutil
import sys
import tempfile
import zipfile

import openpyxl
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


@pytest.fixture(scope="module")
def app_env():
    tmpdir = tempfile.mkdtemp(prefix="mmit_e03_e04_")
    os.environ["ITOPS_DB"] = os.path.join(tmpdir, "test.db")
    os.environ["DATA_DIR"] = tmpdir
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        os.environ[k] = "0"

    import app.db as db
    import app.main as main_mod
    from fastapi.testclient import TestClient
    import app.p4 as p4
    from app.p4 import propcontent, rfpshred, tenancy
    db.init()
    p4.init13()

    # Ensure schemas & migrations are initialized on this fresh DB
    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(1, 'Example Prime LLC', '2026-01-01')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(2, 'Second Tenant Corp', '2026-01-01')")
    rfpshred.migrate()
    propcontent.migrate()

    # Create users with different roles
    pw_hash = main_mod.hashpw("StrongPass!2026#Test")
    users_spec = [
        ("prop_admin", "Admin,Proposal", 1, 1),
        ("prop_writer", "Proposal", 0, 1),
        ("bd_user", "BD", 0, 1),
        ("exec_user", "Executive", 0, 1),
        ("reviewer_a", "Network", 0, 1),
        ("cust_user", "Customer", 0, 1),
        ("self_emp", "Network", 0, 1),
        ("org2_prop", "Proposal", 0, 2),
    ]
    with db.conn() as c:
        for uname, grps, is_pa, oid in users_spec:
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, groups, platform_admin, active) VALUES(?,?,?,?,1)",
                (uname, pw_hash, grps, is_pa),
            )
            c.execute("INSERT OR REPLACE INTO org_members(username, org_id, role) VALUES(?,?,?)", (uname, oid, "operator"))

    # Create two opportunities A and B
    with db.conn() as c:
        cur = c.execute(
            """INSERT INTO bd_opps(number, name, customer_name, stage, est_value, owner, due_ts, response_due, created)
               VALUES('OPP-2026-001', 'Zero-Trust Network Modernization', 'Example Federal Agency', 'Active Proposal',
                      4500000, 'prop_writer', '2026-12-30', '2026-12-30T17:00:00Z', '2026-12-01')"""
        )
        opp_a = int(cur.lastrowid)
        cur = c.execute(
            """INSERT INTO bd_opps(number, name, customer_name, stage, est_value, owner, due_ts, response_due, created)
               VALUES('OPP-2026-002', 'Cloud SOC Managed Operations', 'Example Civilian Agency', 'Active Proposal',
                      3200000, 'prop_writer', '2027-01-15', '2027-01-15T17:00:00Z', '2026-12-02')"""
        )
        opp_b = int(cur.lastrowid)

    # Create API tokens for Org 1 and Org 2
    def _make_token(client_id: str, org_id: int, scopes: str) -> str:
        raw_tok = f"tok_{client_id}_{org_id}_secret"
        thash = hashlib.sha256(raw_tok.encode("utf-8")).hexdigest()
        with db.conn() as c:
            c.execute(
                "INSERT OR REPLACE INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts, disabled) VALUES(?,?,?,?,?,?,?,0)",
                (org_id, client_id, client_id, thash, scopes, "prop_admin", "2026-12-01"),
            )
            c.execute(
                "INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp) VALUES(?,?,?,?,?)",
                (thash, client_id, org_id, scopes, 4102444800.0),
            )
        return raw_tok

    tok_org1 = _make_token("e03_org1", 1, "proposals:read proposals:write library:read library:write")
    tok_org2 = _make_token("e03_org2", 2, "proposals:read proposals:write library:read library:write")
    tok_ro = _make_token("e03_ro", 1, "proposals:read library:read")

    client = TestClient(main_mod.app)

    import re
    for k, v in (("banner_enabled", "0"), ("banner_after_enabled", "0")):
        db.ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))

    def login(username: str, password: str = "StrongPass!2026#Test") -> TestClient:
        cl = TestClient(main_mod.app)
        r0 = cl.get("/login")
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r0.text) or re.search(r'name="csrf-token"\s+content="([^"]+)"', r0.text)
        tok = m.group(1) if m else ""
        r = cl.post("/login", data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)
        assert r.status_code in (302, 303), f"login failed for {username}: {r.status_code}"
        r1 = cl.get("/about")
        m2 = re.search(r'name="csrf-token"\s+content="([^"]+)"', r1.text)
        if m2:
            cl.headers["X-CSRF-Token"] = m2.group(1)
        elif tok:
            cl.headers["X-CSRF-Token"] = tok
        return cl

    yield {
        "client": client,
        "login": login,
        "db": db,
        "rfpshred": rfpshred,
        "propcontent": propcontent,
        "opp_a": opp_a,
        "opp_b": opp_b,
        "tok_org1": tok_org1,
        "tok_org2": tok_org2,
        "tok_ro": tok_ro,
        "tmpdir": tmpdir,
    }
    shutil.rmtree(tmpdir, ignore_errors=True)


def _synthetic_12_page_rfp() -> str:
    """Synthetic 12-page RFP with Table of Contents + Sections C, L, M containing 41 requirements."""
    pages = [
        # Page 1: Cover + Table of Contents (must produce 0 requirements)
        """--- PAGE 1 ---
SOLICITATION EXAMPLE-2026-R-0099
TABLE OF CONTENTS
Section C - Statement of Work ............................ 2
C.1 Program Management shall be described ................ 2
Section L - Instructions to Offerors ..................... 8
Section M - Evaluation Factors ........................... 11""",
    ]
    # Pages 2..7: Section C (25 requirements across 6 pages)
    c_idx = 1
    for pg in range(2, 8):
        lines = [f"--- PAGE {pg} ---"]
        if pg == 2:
            lines.append("SECTION C - STATEMENT OF WORK")
        count = 5 if pg == 2 else 4
        for _ in range(count):
            verb = ("shall", "must", "will", "should", "may")[c_idx % 5]
            lines.append(
                f"C.{c_idx} The contractor {verb} operate resilient network telemetry services at endpoint 198.51.100.{c_idx} with documented SLAs."
            )
            c_idx += 1
        pages.append("\n".join(lines))

    # Pages 8..10: Section L (10 requirements across 3 pages)
    l_idx = 1
    for pg in range(8, 11):
        lines = [f"--- PAGE {pg} ---"]
        if pg == 8:
            lines.append("SECTION L - INSTRUCTIONS TO OFFERORS")
        count = 4 if pg == 8 else 3
        for _ in range(count):
            lines.append(
                f"L.{l_idx} The offeror shall submit Volume I technical approach addressing telemetry and referencing M.{min(l_idx, 6)}."
            )
            l_idx += 1
        pages.append("\n".join(lines))

    # Pages 11..12: Section M (6 requirements across 2 pages)
    m_idx = 1
    for pg in range(11, 13):
        lines = [f"--- PAGE {pg} ---"]
        if pg == 11:
            lines.append("SECTION M - EVALUATION FACTORS FOR AWARD")
        for _ in range(3):
            lines.append(
                f"M.{m_idx} The Government will evaluate technical maturity and resilient telemetry architecture for factor {m_idx}."
            )
            m_idx += 1
        pages.append("\n".join(lines))

    return "\n\n".join(pages)


# ================================================================ E-03 Tests
def test_e03_shredder_12_page_rfp_skips_toc(app_env):
    rfp_text = _synthetic_12_page_rfp()
    reqs = app_env["rfpshred"].shred_rfp_text(rfp_text)
    assert len(reqs) == 41, f"Expected 41 requirements, got {len(reqs)}"
    # None from page 1 (Table of Contents)
    assert all(r["page"] >= 2 for r in reqs)
    assert sum(1 for r in reqs if r["section"] == "C") == 25
    assert sum(1 for r in reqs if r["section"] == "L") == 10
    assert sum(1 for r in reqs if r["section"] == "M") == 6
    # L-to-M cross-reference detected
    l1 = next(r for r in reqs if r["para_ref"] == "L.1")
    assert l1["m_ref"] == "M.1"
    assert l1["page"] == 8


def test_e03_shred_upload_docx_and_amendment_diff(app_env):
    cl = app_env["login"]("prop_writer")
    opp_a = app_env["opp_a"]

    # Build a synthetic DOCX of the 12-page RFP and upload it
    rfp_text = _synthetic_12_page_rfp()
    docx_bytes = app_env["propcontent"].build_docx_bytes(
        "RFP Solicitation",
        [("", rfp_text.splitlines())],
    )
    r = cl.post(
        f"/proposals/{opp_a}/shred",
        data={"kind": "RFP", "version": "1.0"},
        files={"file": ("rfp_v1.docx", docx_bytes, "application/vnd.openxmlformats-officedocument.wordprocessingml.document")},
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)

    rows = app_env["db"].q("SELECT * FROM bd_requirements WHERE org_id=1 AND opp_id=?", (opp_a,))
    assert len(rows) == 41

    # Upload an Amendment changing exactly 3 paragraphs (C.2, L.1, M.3)
    amend_text = """--- PAGE 1 ---
SECTION C - STATEMENT OF WORK
C.2 The contractor must operate resilient network telemetry services with 99.99% uptime and quarterly DR drills.
SECTION L - INSTRUCTIONS TO OFFERORS
L.1 The offeror shall submit Volume I technical approach in 25 pages or fewer referencing M.1.
SECTION M - EVALUATION FACTORS FOR AWARD
M.3 The Government will evaluate technical maturity, zero-trust controls, and DR readiness for factor 3."""

    r2 = cl.post(
        f"/proposals/{opp_a}/shred",
        data={"kind": "Amendment", "version": "A001", "pasted_text": amend_text},
        follow_redirects=False,
    )
    assert r2.status_code in (302, 303)

    changed = app_env["db"].q(
        "SELECT para_ref, text FROM bd_requirements WHERE org_id=1 AND opp_id=? AND changed_by_amendment=1 ORDER BY para_ref",
        (opp_a,),
    )
    assert [c["para_ref"] for c in changed] == ["C.2", "L.1", "M.3"]
    hist = app_env["db"].q("SELECT * FROM bd_requirement_history WHERE org_id=1 AND opp_id=?", (opp_a,))
    assert len(hist) == 3
    assert any("198.51.100.2" in h["old_text"] for h in hist)


def test_e03_matrix_xlsx_csv_formula_safety(app_env):
    cl = app_env["login"]("prop_writer")
    opp_a = app_env["opp_a"]

    # Add a requirement with a spreadsheet formula injection payload
    r = cl.post(
        f"/proposals/{opp_a}/matrix/req",
        data={
            "ref": "C.99",
            "section": "C",
            "page": "7",
            "req_type": "shall",
            "text": "=CMD|' /C calc'!A0 shall be neutralized",
            "owner": "=SUM(1,2)",
            "compliance": "Compliant",
        },
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)

    # XLSX export opens with openpyxl and neutralizes formulas
    rx = cl.get(f"/proposals/{opp_a}/matrix.xlsx")
    assert rx.status_code == 200
    wb = openpyxl.load_workbook(io.BytesIO(rx.content))
    ws = wb.active
    rows = list(ws.iter_rows(values_only=True))
    assert rows[0][0] == "Ref"
    assert len(rows) >= 42
    c99 = next(row for row in rows if row[0] == "C.99")
    assert str(c99[5]).startswith("'=CMD")
    assert str(c99[10]).startswith("'=SUM")

    # CSV export also neutralizes formulas
    rc = cl.get(f"/proposals/{opp_a}/matrix.csv")
    assert rc.status_code == 200
    assert "'=CMD" in rc.text
    assert "'=SUM" in rc.text

    # JSON export includes readiness rollup
    rj = cl.get(f"/proposals/{opp_a}/matrix.json")
    assert rj.status_code == 200
    data = rj.json()
    assert data["readiness"]["total_requirements"] >= 42


def test_e03_red_team_must_fix_blocks_final_and_g4(app_env):
    cl = app_env["login"]("prop_writer")
    exec_cl = app_env["login"]("exec_user")
    opp_a = app_env["opp_a"]

    # Create outline section
    r = cl.post(
        f"/proposals/{opp_a}/outline",
        data={"volume": "Volume I - Technical", "number": "1.1", "title": "Technical Architecture", "page_limit": "15", "owner": "prop_writer"},
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)
    sec = app_env["db"].q("SELECT id FROM bd_outline WHERE org_id=1 AND opp_id=? ORDER BY id DESC LIMIT 1", (opp_a,), one=True)
    sid = sec["id"]

    # Create Red team review with reviewer_a assigned
    r = cl.post(
        f"/proposals/{opp_a}/reviews",
        data={"color": "Red", "scheduled": "2026-12-22", "chair": "prop_writer", "reviewers": "reviewer_a"},
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)
    rev = app_env["db"].q("SELECT id FROM bd_reviews WHERE org_id=1 AND opp_id=? ORDER BY id DESC LIMIT 1", (opp_a,), one=True)
    rid = rev["id"]

    # Reviewer A logs 2 Must-fix comments on Opp A
    rev_cl = app_env["login"]("reviewer_a")
    for idx in (1, 2):
        rc = rev_cl.post(
            f"/proposals/{opp_a}/reviews/{rid}/comment",
            data={"severity": "Must fix", "comment": f"Critical gap #{idx}", "outline_id": str(sid)},
            follow_redirects=False,
        )
        assert rc.status_code in (302, 303)

    # Reviewer A gets 403 on Opp B!
    assert rev_cl.get(f"/proposals/{app_env['opp_b']}/reviews").status_code == 403

    # Marking outline Final is BLOCKED (409)
    r_block = cl.post(
        f"/proposals/{opp_a}/outline/{sid}",
        data={"owner": "prop_writer", "writer": "prop_writer", "status": "Final", "page_limit": "15"},
        follow_redirects=False,
    )
    assert r_block.status_code == 409

    # Gold/Red sign-off and G4 submit are BLOCKED (409)
    assert exec_cl.post(f"/proposals/{opp_a}/reviews/{rid}/signoff", data={"summary": "Approve"}, follow_redirects=False).status_code == 409
    assert cl.post(f"/proposals/{opp_a}/submit", data={"method": "Portal", "allow_without_receipt": "1"}, follow_redirects=False).status_code == 409

    # Resolve both Must-fix comments -> unblocks Final, sign-off, and Submit!
    comments = app_env["db"].q("SELECT id FROM bd_review_comments WHERE org_id=1 AND review_id=?", (rid,))
    for c in comments:
        cl.post(f"/proposals/{opp_a}/reviews/{rid}/comments/{c['id']}/resolve", data={"disposition": "Resolved"}, follow_redirects=False)

    r_ok = cl.post(
        f"/proposals/{opp_a}/outline/{sid}",
        data={"owner": "prop_writer", "writer": "prop_writer", "status": "Final", "page_limit": "15"},
        follow_redirects=False,
    )
    assert r_ok.status_code in (302, 303)
    assert exec_cl.post(f"/proposals/{opp_a}/reviews/{rid}/signoff", data={"summary": "Approved for G4"}, follow_redirects=False).status_code in (302, 303)


def test_e03_qa_sha256_and_submit_receipt_and_scanned_pdf(app_env):
    cl = app_env["login"]("prop_writer")
    opp_a = app_env["opp_a"]
    req = app_env["db"].q("SELECT id FROM bd_requirements WHERE org_id=1 AND opp_id=? LIMIT 1", (opp_a,), one=True)

    # Log Q&A and record answer with SHA-256
    cl.post(f"/proposals/{opp_a}/qa", data={"number": "Q-001", "req_id": str(req["id"]), "question": "Confirm page limit excludes resumes."}, follow_redirects=False)
    qa = app_env["db"].q("SELECT id FROM bd_questions WHERE org_id=1 AND opp_id=? ORDER BY id DESC LIMIT 1", (opp_a,), one=True)
    ans_text = "Confirmed: resumes are excluded from the 25-page technical limit."
    cl.post(f"/proposals/{opp_a}/qa/{qa['id']}/answer", data={"answer": ans_text, "impact_note": "More room for architecture"}, follow_redirects=False)
    qa_row = app_env["db"].q("SELECT answer_sha256 FROM bd_questions WHERE id=?", (qa["id"],), one=True)
    assert qa_row["answer_sha256"] == hashlib.sha256(ans_text.encode("utf-8")).hexdigest()

    # Matrix page shows the linked Q&A answer
    rm = cl.get(f"/proposals/{opp_a}/matrix")
    assert rm.status_code == 200
    assert "resumes are excluded" in rm.text

    # Scanned PDF (empty text layer) returns graceful OCR notice and accepts pasted text
    fake_scanned_pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF"
    text_out, ocr_used, notice = app_env["rfpshred"].extract_pdf_text(fake_scanned_pdf)
    assert text_out == "" and not ocr_used and "paste" in notice.lower()

    # Submit page shows countdown with UTC
    rs = cl.get(f"/proposals/{opp_a}/submit")
    assert rs.status_code == 200
    assert "UTC" in rs.text

    # Submit without receipt warns (does not mark Submitted)
    rw = cl.post(f"/proposals/{opp_a}/submit", data={"method": "Portal"}, follow_redirects=False)
    assert rw.status_code in (302, 303)
    assert app_env["db"].q("SELECT stage FROM bd_opps WHERE id=?", (opp_a,), one=True)["stage"] != "Submitted / BAFO"

    # Submit WITH receipt stores SHA-256 and advances stage to Submitted / BAFO
    receipt_bytes = b"PORTAL-RECEIPT-2026-12-20-CONFIRMED"
    rsub = cl.post(
        f"/proposals/{opp_a}/submit",
        data={"method": "Portal", "receipt_ref": "RCPT-001"},
        files={"receipt_file": ("receipt.txt", receipt_bytes, "text/plain")},
        follow_redirects=False,
    )
    assert rsub.status_code in (302, 303)
    sub = app_env["db"].q("SELECT * FROM bd_submission WHERE opp_id=?", (opp_a,), one=True)
    assert sub["receipt_sha256"] == hashlib.sha256(receipt_bytes).hexdigest()
    assert app_env["db"].q("SELECT stage FROM bd_opps WHERE id=?", (opp_a,), one=True)["stage"] == "Submitted / BAFO"


def test_e03_rbac_customer_403_and_bd_readonly(app_env):
    opp_a = app_env["opp_a"]
    cust_cl = app_env["login"]("cust_user")
    for path in (f"/proposals/{opp_a}/shred", f"/proposals/{opp_a}/matrix", f"/proposals/{opp_a}/outline", f"/proposals/{opp_a}/reviews", f"/proposals/{opp_a}/qa", f"/proposals/{opp_a}/submit"):
        assert cust_cl.get(path).status_code == 403

    bd_cl = app_env["login"]("bd_user")
    assert bd_cl.get(f"/proposals/{opp_a}/matrix").status_code == 200
    assert bd_cl.post(f"/proposals/{opp_a}/shred", data={"kind": "RFP", "pasted_text": "C.1 shall work."}).status_code == 403


# ================================================================ E-04 Tests
def test_e04_boilerplate_versioning_approval_and_outline_insert(app_env):
    cl = app_env["login"]("prop_writer")
    exec_cl = app_env["login"]("exec_user")
    opp_a = app_env["opp_a"]

    # Create corporate boilerplate item
    r = cl.post(
        "/library/items",
        data={
            "kind": "Boilerplate",
            "title": "Example Prime LLC Corporate Quality Management",
            "body": "Example Prime LLC maintains ISO 9001 and ISO 20000-1 processes across all federal deliveries.",
            "tags": "541512, quality, Federal",
            "corporate": "1",
            "review_due": "2026-12-01",
        },
        follow_redirects=False,
    )
    assert r.status_code in (302, 303)
    item = app_env["db"].q("SELECT * FROM lib_items WHERE org_id=1 ORDER BY id DESC LIMIT 1", one=True)
    iid = item["id"]

    # Proposal user cannot approve corporate boilerplate -> 403; Executive CAN approve!
    assert cl.post(f"/library/items/{iid}/approve", follow_redirects=False).status_code == 403
    assert exec_cl.post(f"/library/items/{iid}/approve", follow_redirects=False).status_code in (302, 303)
    assert app_env["db"].q("SELECT status FROM lib_items WHERE id=?", (iid,), one=True)["status"] == "Approved"

    # Insert approved v1 into E-03 outline section -> creates lib_usage with version=1
    sec = app_env["db"].q("SELECT id FROM bd_outline WHERE org_id=1 AND opp_id=? LIMIT 1", (opp_a,), one=True)
    r_ins = cl.post(f"/library/items/{iid}/insert", data={"opp_id": str(opp_a), "outline_id": str(sec["id"])}, follow_redirects=False)
    assert r_ins.status_code in (302, 303)
    usage = app_env["db"].q("SELECT * FROM lib_usage WHERE org_id=1 AND item_id=?", (iid,))
    assert len(usage) == 1 and usage[0]["version"] == 1 and usage[0]["outline_id"] == sec["id"]
    sec_after = app_env["db"].q("SELECT content FROM bd_outline WHERE id=?", (sec["id"],), one=True)
    assert "ISO 9001" in sec_after["content"]

    # Editing approved text creates v2 Draft; v1 stays retrievable in lib_versions
    r_ed = cl.post(
        f"/library/items/{iid}",
        data={
            "title": "Example Prime LLC Corporate Quality Management",
            "body": "Updated v2 body with continuous monitoring metrics.",
            "tags": "541512, quality, Federal",
            "corporate": "1",
            "review_due": "2027-06-01",
        },
        follow_redirects=False,
    )
    assert r_ed.status_code in (302, 303)
    updated = app_env["db"].q("SELECT version, status FROM lib_items WHERE id=?", (iid,), one=True)
    assert updated["version"] == 2 and updated["status"] == "Draft"
    vers = app_env["db"].q("SELECT version, body, status FROM lib_versions WHERE item_id=? ORDER BY version ASC", (iid,))
    assert len(vers) == 2
    assert vers[0]["version"] == 1 and "ISO 9001" in vers[0]["body"] and vers[0]["status"] == "Approved"
    assert vers[1]["version"] == 2 and vers[1]["status"] == "Draft"


def test_e04_past_performance_relevance_search_and_docx_csv_export(app_env):
    cl = app_env["login"]("prop_writer")
    refs_seed = [
        ("C-2025-01", "Federal Zero-Trust Core", "Example DoD Agency", "Federal", "Prime", 5000000, "2023-01-01", "2025-12-31", "541512", "zero-trust, network, cloud"),
        ("C-2024-02", "Federal Telemetry Modernization", "Example Civilian Agency", "Federal", "Prime", 3000000, "2022-01-01", "2024-11-30", "541512", "network"),
        ("C-2020-03", "Legacy Federal Network", "Example Old Agency", "Federal", "Prime", 2000000, "2018-01-01", "2020-06-30", "541512", "zero-trust, network"),
        ("C-2025-04", "=HYPERLINK('http://198.51.100.5','Commercial SOC')", "Example Commercial Corp", "Commercial", "Sub", 1500000, "2024-01-01", "2026-06-30", "541512", "zero-trust, cloud"),
    ]
    for cref, title, cname, ctype, role, val, ps, pe, naics, tags in refs_seed:
        r = cl.post(
            "/library/past-performance",
            data={
                "contract_ref": cref, "title": title, "customer_name": cname, "customer_type": ctype,
                "role": role, "value": str(val), "pop_start": ps, "pop_end": pe,
                "naics_codes": naics, "relevance_tags": tags, "scope_summary": f"Scope for {title}",
            },
            follow_redirects=False,
        )
        assert r.status_code in (302, 303)

    # Relevance search: NAICS 541512, Federal, last 3 years, tags zero-trust+network -> exactly 2 matching, ranked by overlap
    matched = app_env["propcontent"].search_past_performance(
        1, naics="541512", customer_type="Federal", recency_years=3,
        tags=["zero-trust", "network"], ref_date=dt.date(2026, 12, 20),
    )
    assert len(matched) == 2
    assert matched[0]["contract_ref"] == "C-2025-01"
    assert matched[1]["contract_ref"] == "C-2024-02"
    assert matched[0]["relevance_score"] > matched[1]["relevance_score"]

    # Export DOCX opens cleanly and lists the selected refs
    ids = [str(m["id"]) for m in matched]
    r_docx = cl.post("/library/past-performance/export.docx", data={"ref_ids": ids})
    assert r_docx.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_docx.content)) as zf:
        assert "word/document.xml" in zf.namelist()
        xml_txt = zf.read("word/document.xml").decode("utf-8")
        assert "Federal Zero-Trust Core" in xml_txt
        assert "Federal Telemetry Modernization" in xml_txt

    # Export CSV neutralizes formula cells
    r_csv = cl.get("/library/past-performance/export.csv")
    assert r_csv.status_code == 200
    assert "'=HYPERLINK" in r_csv.text


def test_e04_resumes_lcat_match_pii_guard_and_key_personnel_conflicts(app_env):
    cl = app_env["login"]("prop_writer")
    self_cl = app_env["login"]("self_emp")
    db = app_env["db"]

    # Seed 6 fictional people for Example Prime LLC
    people_seed = [
        ("Alice Vance", "self_emp", "Principal Network Architect", "Bachelor of Science", 12, [{"name": "CCIE", "expires": "2027-06-01"}]),
        ("Ben Ortiz", "bortiz", "Network Engineer", "Bachelor of Science", 7, [{"name": "CCIE", "expires": "2026-12-30"}]),
        ("Cara Patel", "cpatel", "Senior Systems Engineer", "Master of Science", 11, [{"name": "CISSP", "expires": "2028-01-01"}]),
        ("Devon Brooks", "dbrooks", "Junior Analyst", "Associate", 3, []),
        ("Elena Ross", "eross", "Security Architect", "Master of Science", 14, [{"name": "CISSP", "expires": "2027-09-01"}]),
        ("Frank Lin", "flin", "Program Manager", "Master of Business Administration", 15, [{"name": "PMP", "expires": "2028-03-01"}]),
    ]
    pids = []
    with db.conn() as c:
        for name, uname, title, deg, yrs, certs in people_seed:
            cur = c.execute(
                """INSERT INTO people(org_id, full_name, username, title, degrees_summary, years_experience, certifications, resume_summary)
                   VALUES(1, ?, ?, ?, ?, ?, ?, ?)""",
                (name, uname, title, deg, yrs, json.dumps(certs), f"Work summary for {name}"),
            )
            pids.append(int(cur.lastrowid))

    # LCAT "Senior Network Engineer, 10 yrs, Bachelor, cert CCIE": Alice meets; Ben has years gap; Cara has cert gap
    res = app_env["propcontent"].match_lcat(1, "Senior Network Engineer", min_years=10, min_degree="Bachelor", required_certs=["CCIE"])
    by_name = {r["name"]: r for r in res}
    assert by_name["Alice Vance"]["meets"] is True and by_name["Alice Vance"]["gaps"] == []
    assert by_name["Ben Ortiz"]["meets"] is False and any("10+ years" in g for g in by_name["Ben Ortiz"]["gaps"])
    assert by_name["Cara Patel"]["meets"] is False and any("CCIE" in g for g in by_name["Cara Patel"]["gaps"])

    # Expiring certification detected for Ben Ortiz (expires 2026-12-30)
    exp = app_env["propcontent"].expiring_certifications(1, within_days=30, ref_date=dt.date(2026, 12, 20))
    assert any(e["name"] == "Ben Ortiz" and e["cert_name"] == "CCIE" for e in exp)

    # pii_guard hard-rejects an SSN-shaped string pasted into a resume field (HTTP 400)
    r_pii = self_cl.post(
        f"/library/resumes/person/{pids[0]}",
        data={
            "degrees_summary": "BS Computer Science",
            "years_experience": "12",
            "resume_summary": "My SSN is 123-45-6789 for verification.",
        },
        follow_redirects=False,
    )
    assert r_pii.status_code == 400

    # Employee CAN update their own clean resume, CANNOT update someone else's (403)
    assert self_cl.post(
        f"/library/resumes/person/{pids[0]}",
        data={"degrees_summary": "MS Network Engineering", "years_experience": "13", "resume_summary": "Clean technical bio."},
        follow_redirects=False,
    ).status_code in (302, 303)
    assert self_cl.post(
        f"/library/resumes/person/{pids[1]}",
        data={"degrees_summary": "BS", "years_experience": "8", "resume_summary": "Unauthorized edit"},
        follow_redirects=False,
    ).status_code == 403

    # Resume DOCX & Markdown exports work
    r_rdocx = cl.get(f"/library/resumes/person/{pids[0]}/export.docx?layout=federal")
    assert r_rdocx.status_code == 200
    with zipfile.ZipFile(io.BytesIO(r_rdocx.content)) as zf:
        assert "Alice Vance" in zf.read("word/document.xml").decode("utf-8")

    # Key personnel conflict: Alice proposed 100% on two overlapping opportunities -> conflict detected!
    opp_a, opp_b = app_env["opp_a"], app_env["opp_b"]
    cl.post(
        f"/proposals/{opp_a}/key-personnel",
        data={"person_id": str(pids[0]), "role": "Chief Architect", "allocation_pct": "100", "pop_start": "2027-01-01", "pop_end": "2027-12-31"},
        follow_redirects=False,
    )
    cl.post(
        f"/proposals/{opp_b}/key-personnel",
        data={"person_id": str(pids[0]), "role": "Lead Network Engineer", "allocation_pct": "100", "pop_start": "2027-06-01", "pop_end": "2028-05-31"},
        follow_redirects=False,
    )
    conflicts = app_env["propcontent"].detect_key_personnel_conflicts(1)
    assert len(conflicts) == 1
    assert conflicts[0]["person_id"] == pids[0]
    assert conflicts[0]["total_allocation_pct"] == 200
    # UI page displays the conflict warning
    r_kp = cl.get(f"/proposals/{opp_a}/key-personnel")
    assert r_kp.status_code == 200
    assert "Allocation Conflicts Detected" in r_kp.text

    # Customer-side account gets 403 on all E-04 routes
    cust_cl = app_env["login"]("cust_user")
    for path in ("/proposals/content", "/library/past-performance", "/library/resumes", f"/proposals/{opp_a}/key-personnel"):
        assert cust_cl.get(path).status_code == 403


# ================================================================ API v1 Parity & Multi-Tenant Isolation
def test_api_v1_proposals_and_library_tenant_isolation(app_env):
    cl = app_env["client"]
    opp_a = app_env["opp_a"]
    h1 = {"Authorization": f"Bearer {app_env['tok_org1']}"}
    h2 = {"Authorization": f"Bearer {app_env['tok_org2']}"}
    h_ro = {"Authorization": f"Bearer {app_env['tok_ro']}"}

    # Org 1 API reads its requirements & readiness; Org 2 sees 0 requirements for Opp A
    r1 = cl.get(f"/api/v1/proposals/{opp_a}/requirements", headers=h1)
    assert r1.status_code == 200 and len(r1.json()["items"]) >= 41
    r2 = cl.get(f"/api/v1/proposals/{opp_a}/requirements", headers=h2)
    assert r2.status_code == 200 and len(r2.json()["items"]) == 0

    # Org 2 cannot write into Org 1 -> 403
    r_xorg = cl.post(
        f"/api/v1/proposals/{opp_a}/requirements",
        headers={**h2, "Idempotency-Key": "xorg-req-1"},
        json={"section": "C", "text": "Cross-tenant attempt shall fail.", "org_id": 1},
    )
    assert r_xorg.status_code == 403

    # Read-only token cannot write -> 403
    r_ro = cl.post(
        f"/api/v1/library/items",
        headers={**h_ro, "Idempotency-Key": "ro-item-1"},
        json={"kind": "Boilerplate", "title": "Should Fail"},
    )
    assert r_ro.status_code == 403

    # Org 2 creates its own library item & past performance ref -> isolated from Org 1
    r_lib2 = cl.post(
        "/api/v1/library/items",
        headers={**h2, "Idempotency-Key": "org2-lib-1"},
        json={"kind": "Questionnaire answer", "title": "Org2 SOC2 Encryption Answer", "body": "AES-256 at rest.", "tags": ["soc2"]},
    )
    assert r_lib2.status_code == 201
    org2_item_id = r_lib2.json()["id"]

    # Org 1 cannot fetch Org 2's library item -> 404
    assert cl.get(f"/api/v1/library/items/{org2_item_id}", headers=h1).status_code == 404
    # Org 2 CAN fetch its own item with version history
    r_get2 = cl.get(f"/api/v1/library/items/{org2_item_id}", headers=h2)
    assert r_get2.status_code == 200 and len(r_get2.json()["versions"]) == 1

    # Readiness endpoint works
    r_rdy = cl.get(f"/api/v1/proposals/{opp_a}/readiness", headers=h1)
    assert r_rdy.status_code == 200
    assert r_rdy.json()["ready_for_g4"] is True

    # LCAT match & key personnel API endpoints work
    r_lcat = cl.get("/api/v1/library/lcat-match?lcat=Senior+Network+Engineer&min_years=10&required_certs=CCIE", headers=h1)
    assert r_lcat.status_code == 200 and any(x["meets"] for x in r_lcat.json()["items"])
    r_kp = cl.get(f"/api/v1/library/key-personnel?opp_id={opp_a}", headers=h1)
    assert r_kp.status_code == 200 and len(r_kp.json()["items"]) == 1

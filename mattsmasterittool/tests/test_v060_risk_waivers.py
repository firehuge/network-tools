"""Comprehensive test suite for Policy Exception, Risk Waiver & Compensating Control Register (NIST PM-9 / CA-5, 0.60.0-beta.1)."""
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


def _make_token(client, db, name: str, org_id: int, scopes: str, created_by: str = "rw-api-test") -> str:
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
        tmp = tempfile.mkdtemp(prefix="mmit-v060-rw-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import risk_waivers
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    ts = db.now()
    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(1, 'Org Alpha', ?)", (ts,))
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(2, 'Org Beta', ?)", (ts,))

        users_seed = [
            ("rw_isso1", "IssoPass1!23", "Alpha ISSO 1", "ISSO", 0),
            ("rw_isso1b", "IssoPass1b!23", "Alpha ISSO 2", "ISSO", 0),
            ("rw_auditor1", "AudPass1!23", "Alpha Auditor", "Auditor", 0),
            ("rw_helpdesk1", "HelpPass1!23", "Alpha Helpdesk", "Help Desk", 0),
            ("rw_isso2", "IssoPass2!23", "Beta ISSO", "ISSO", 0),
        ]
        for uname, pw, name, grp, pa in users_seed:
            c.execute("DELETE FROM users WHERE username=?", (uname,))
            c.execute(
                "INSERT INTO users(username, pw_hash, name, email, groups, source, platform_admin, active) "
                "VALUES(?,?,?,?,?,'local',?,1)",
                (uname, db.hashpw(pw), name, f"{uname}@example.local", grp, pa),
            )

        c.execute("DELETE FROM org_members WHERE username LIKE 'rw_%'")
        for uname, oid, role in [
            ("rw_isso1", 1, "isso"),
            ("rw_isso1b", 1, "isso"),
            ("rw_auditor1", 1, "readonly"),
            ("rw_helpdesk1", 1, "operator"),
            ("rw_isso2", 2, "isso"),
        ]:
            c.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (uname, oid, role))

        c.execute("DELETE FROM risk_waiver_events")
        c.execute("DELETE FROM risk_waivers")

    risk_waivers.migrate()

    cl_isso1 = _login_client(main_mod.app, "rw_isso1", "IssoPass1!23")
    cl_isso1b = _login_client(main_mod.app, "rw_isso1b", "IssoPass1b!23")
    cl_auditor1 = _login_client(main_mod.app, "rw_auditor1", "AudPass1!23")
    cl_helpdesk1 = _login_client(main_mod.app, "rw_helpdesk1", "HelpPass1!23")
    cl_isso2 = _login_client(main_mod.app, "rw_isso2", "IssoPass2!23")

    tok_org1_rw = _make_token(client, db, "rw_org1_rw", 1, "compliance:read compliance:write", "rw_isso1")
    tok_org1_ro = _make_token(client, db, "rw_org1_ro", 1, "compliance:read", "rw_auditor1")
    tok_org2_rw = _make_token(client, db, "rw_org2_rw", 2, "compliance:read compliance:write", "rw_isso2")
    tok_no_scope = _make_token(client, db, "rw_no_scope", 1, "assets:read", "rw_isso1")

    yield {
        "app": main_mod.app,
        "client": client,
        "db": db,
        "rw": risk_waivers,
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


def test_expiry_buckets_and_hard_alert(env):
    rw = env["rw"]
    ref = dt.date(2026, 12, 20)
    assert rw.classify_expiry("2026-12-19", as_of_date=ref) == ("expired", -1)
    assert rw.classify_expiry("2026-12-20", as_of_date=ref) == ("expiring_14d", 0)
    assert rw.classify_expiry("2027-01-03", as_of_date=ref) == ("expiring_14d", 14)
    assert rw.classify_expiry("2027-01-04", as_of_date=ref) == ("expiring_30d", 15)
    assert rw.classify_expiry("2027-01-19", as_of_date=ref) == ("expiring_30d", 30)
    assert rw.classify_expiry("2027-01-20", as_of_date=ref) == ("active", 31)

    # Create an already-past-expiry waiver and approve it by an independent reviewer -> hard_expiry_alert True
    past_date = (dt.datetime.now(dt.timezone.utc).date() - dt.timedelta(days=5)).isoformat()
    w, _ = rw.create_waiver(
        1,
        title="Legacy SNMPv2 read-only monitoring",
        policy_or_control_ref="NIST SC-8",
        compensating_controls="Management VLAN isolation and ACL restriction to poller IP",
        expires_at=past_date,
        risk_severity="high",
        requested_by="rw_isso1",
    )
    decided = rw.decide_waiver(1, w["id"], decision="approved", rationale="Temporary approval", actor="rw_isso1b")
    assert decided["status"] == "approved"
    assert decided["expiry_bucket"] == "expired"
    assert decided["hard_expiry_alert"] is True
    assert decided["effective_status"] == "expired"


def test_mandatory_compensating_controls_and_expiry_validation(env):
    cl = env["cl_isso1"]
    r = cl.get("/compliance/risk-waivers?org_id=1")
    assert r.status_code == 200
    _assert_strict_csp_and_wcag(r.text)
    csrf = _extract_csrf(r.text)
    assert csrf

    future_exp = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=45)).isoformat()

    # Blank compensating_controls -> HTTP 400
    r_blank = cl.post(
        "/compliance/risk-waivers/create",
        data={
            "csrf_token": csrf,
            "org_id": "1",
            "title": "Skip MFA for legacy printer",
            "policy_or_control_ref": "NIST IA-2",
            "compensating_controls": "   ",
            "expires_at": future_exp,
        },
        follow_redirects=False,
    )
    assert r_blank.status_code == 400
    assert "compensating control" in r_blank.text.lower()

    # Missing/invalid expires_at -> HTTP 400
    r_no_exp = cl.post(
        "/compliance/risk-waivers/create",
        data={
            "csrf_token": csrf,
            "org_id": "1",
            "title": "Skip MFA for legacy printer",
            "policy_or_control_ref": "NIST IA-2",
            "compensating_controls": "Isolated VLAN + MAC allowlist",
            "expires_at": "not-a-date",
        },
        follow_redirects=False,
    )
    assert r_no_exp.status_code == 400
    assert "expiration" in r_no_exp.text.lower()


def test_sod_self_approval_blocked_and_independent_review_emits_evidence(env):
    cl1 = env["cl_isso1"]
    cl2 = env["cl_isso1b"]
    db = env["db"]

    r = cl1.get("/compliance/risk-waivers?org_id=1")
    csrf1 = _extract_csrf(r.text)
    exp_10d = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=10)).isoformat()

    # Requester rw_isso1 creates waiver (includes formula-injection test payload in title for CSV check)
    r_create = cl1.post(
        "/compliance/risk-waivers/create",
        data={
            "csrf_token": csrf1,
            "org_id": "1",
            "title": "=CMD|' /C calc'!A0 TLS 1.2 exception",
            "policy_or_control_ref": "NIST SC-8",
            "scope_assets": "lab-gw-01",
            "risk_severity": "critical",
            "business_justification": "Vendor patch due next sprint",
            "compensating_controls": "IPsec tunnel wrapper + dedicated firewall rule + IDS alert",
            "linked_finding_ref": "SCAN-2026-9001",
            "expires_at": exp_10d,
        },
        follow_redirects=False,
    )
    assert r_create.status_code == 303
    m = re.search(r"waiver_id=(\d+)", r_create.headers["location"])
    assert m, r_create.headers["location"]
    wid = int(m.group(1))

    # Strict SoD: rw_isso1 tries to self-approve -> HTTP 403 + audit log
    r_self = cl1.post(
        f"/compliance/risk-waivers/{wid}/decide",
        data={
            "csrf_token": csrf1,
            "org_id": "1",
            "decision": "approved",
            "decision_rationale": "Approving my own waiver",
        },
        follow_redirects=False,
    )
    assert r_self.status_code == 403
    assert "separation of duties" in r_self.text.lower()

    with db.conn() as c:
        sod_logs = c.execute(
            "SELECT action, target FROM audit WHERE action='compliance.risk_waivers.sod_violation' ORDER BY id DESC LIMIT 5"
        ).fetchall()
    assert sod_logs, "Expected SoD violation entry in audit_log"

    # Independent reviewer rw_isso1b approves -> 303 + PM-9/CA-5 evidence emitted
    r2 = cl2.get(f"/compliance/risk-waivers?org_id=1&waiver_id={wid}")
    assert r2.status_code == 200
    _assert_strict_csp_and_wcag(r2.text)
    csrf2 = _extract_csrf(r2.text)

    r_ok = cl2.post(
        f"/compliance/risk-waivers/{wid}/decide",
        data={
            "csrf_token": csrf2,
            "org_id": "1",
            "decision": "approved",
            "decision_rationale": "Verified IPsec tunnel and IDS telemetry",
        },
        follow_redirects=False,
    )
    assert r_ok.status_code == 303

    w = env["rw"].load_waiver_for_orgs(wid, {1})
    assert w is not None
    assert w["status"] == "approved"
    assert w["decided_by"] == "rw_isso1b"
    assert w["expiry_bucket"] == "expiring_14d"
    assert w["evidence_artifact_id"] is not None
    assert len(w["report_sha256"]) == 64

    with db.conn() as c:
        art = c.execute("SELECT * FROM evidence_vault_artifacts WHERE id=?", (w["evidence_artifact_id"],)).fetchone()
        assert art is not None
        links = c.execute(
            "SELECT framework_key, control_id FROM evidence_vault_links WHERE artifact_id=?",
            (w["evidence_artifact_id"],),
        ).fetchall()
        ctrl_ids = {row["control_id"] for row in links}
        assert "PM-9" in ctrl_ids and "CA-5" in ctrl_ids
        ae = c.execute(
            "SELECT * FROM auto_evidence_events WHERE org_id=1 AND event_type='risk_waiver_decision' AND evidence_artifact_id=?",
            (w["evidence_artifact_id"],),
        ).fetchone()
        assert ae is not None

    # Independent reviewer can also revoke -> updates status and emits new evidence
    r_rev = cl2.post(
        f"/compliance/risk-waivers/{wid}/decide",
        data={
            "csrf_token": csrf2,
            "org_id": "1",
            "decision": "revoked",
            "decision_rationale": "Vendor patch deployed early",
        },
        follow_redirects=False,
    )
    assert r_rev.status_code == 303
    w_rev = env["rw"].load_waiver_for_orgs(wid, {1})
    assert w_rev["status"] == "revoked"
    assert any(e["event_type"] == "revoked" for e in w_rev["events"])

    # 1-click POA&M promotion (and idempotency on second call)
    r_poam1 = cl2.post(
        f"/compliance/risk-waivers/{wid}/promote-poam",
        data={"csrf_token": csrf2, "org_id": "1"},
        follow_redirects=False,
    )
    assert r_poam1.status_code == 303
    w_p1 = env["rw"].load_waiver_for_orgs(wid, {1})
    assert w_p1["linked_poam_id"] is not None
    first_poam_id = w_p1["linked_poam_id"]

    r_poam2 = cl2.post(
        f"/compliance/risk-waivers/{wid}/promote-poam",
        data={"csrf_token": csrf2, "org_id": "1"},
        follow_redirects=False,
    )
    assert r_poam2.status_code == 303
    w_p2 = env["rw"].load_waiver_for_orgs(wid, {1})
    assert w_p2["linked_poam_id"] == first_poam_id


def test_exports_csv_json_pdf_and_tenancy_rbac_csrf(env):
    cl1 = env["cl_isso1"]
    cl2 = env["cl_isso2"]
    cl_aud = env["cl_auditor1"]
    cl_hd = env["cl_helpdesk1"]

    # Create a waiver in Org 2 to verify zero cross-tenant leakage
    exp_20d = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=20)).isoformat()
    w_org2, _ = env["rw"].create_waiver(
        2,
        title="Beta Org Secret Waiver",
        policy_or_control_ref="NIST AC-6",
        compensating_controls="Dedicated bastion + session recording",
        expires_at=exp_20d,
        risk_severity="medium",
        requested_by="rw_isso2",
    )

    # Org 1 cannot view Org 2 UI, CSV, JSON, or PDF
    assert cl1.get("/compliance/risk-waivers?org_id=2").status_code == 403
    assert cl1.get(f"/compliance/risk-waivers/{w_org2['id']}/certificate.pdf?org_id=1").status_code == 404
    assert cl1.get(f"/compliance/risk-waivers/{w_org2['id']}/certificate.pdf?org_id=2").status_code == 403

    # Org 1 CSV export: formula neutralized and no Org 2 data
    r_csv = cl1.get("/compliance/risk-waivers/export.csv?org_id=1")
    assert r_csv.status_code == 200
    assert "Beta Org Secret Waiver" not in r_csv.text
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    assert rows
    formula_rows = [row for row in rows if "TLS 1.2 exception" in row["title"]]
    assert formula_rows
    assert formula_rows[0]["title"].startswith("'="), f"CSV formula not neutralized: {formula_rows[0]['title']}"

    # Org 1 JSON export: deterministic report_sha256
    r_json = cl1.get("/compliance/risk-waivers/export.json?org_id=1")
    assert r_json.status_code == 200
    jdata = r_json.json()
    assert jdata["schema"] == "mmit.risk_waiver_register.v1"
    assert len(jdata["report_sha256"]) == 64
    assert all(w["org_id"] == 1 for w in jdata["waivers"])
    # Verify digest matches canonical payload without report_sha256
    expected_sha = jdata.pop("report_sha256")
    calc_sha = hashlib.sha256(json.dumps(jdata, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert calc_sha == expected_sha

    # Org 1 PDF certificate export: valid %PDF-
    wid1 = jdata["waivers"][0]["id"]
    r_pdf = cl1.get(f"/compliance/risk-waivers/{wid1}/certificate.pdf?org_id=1")
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"].startswith("application/pdf")
    assert r_pdf.content.startswith(b"%PDF-")

    # RBAC: Help Desk denied 403; Auditor can GET but denied POST 403
    assert cl_hd.get("/compliance/risk-waivers?org_id=1").status_code == 403
    r_aud = cl_aud.get("/compliance/risk-waivers?org_id=1")
    assert r_aud.status_code == 200
    aud_csrf = _extract_csrf(r_aud.text)
    r_aud_post = cl_aud.post(
        "/compliance/risk-waivers/create",
        data={
            "csrf_token": aud_csrf,
            "org_id": "1",
            "title": "Auditor attempt",
            "policy_or_control_ref": "NIST PM-9",
            "compensating_controls": "Monitoring",
            "expires_at": exp_20d,
        },
        follow_redirects=False,
    )
    assert r_aud_post.status_code == 403

    # CSRF: POST without csrf_token rejected with 403
    r_nocsrf = cl1.post(
        "/compliance/risk-waivers/create",
        data={
            "org_id": "1",
            "title": "No CSRF",
            "policy_or_control_ref": "NIST PM-9",
            "compensating_controls": "Monitoring",
            "expires_at": exp_20d,
        },
        follow_redirects=False,
    )
    assert r_nocsrf.status_code == 403

    # Org 2 cannot decide Org 1 waiver
    r_o2 = cl2.get("/compliance/risk-waivers?org_id=2")
    csrf2 = _extract_csrf(r_o2.text)
    r_cross = cl2.post(
        f"/compliance/risk-waivers/{wid1}/decide",
        data={"csrf_token": csrf2, "org_id": "2", "decision": "rejected", "decision_rationale": "Cross-tenant"},
        follow_redirects=False,
    )
    assert r_cross.status_code == 404


def test_rest_api_v1_list_create_idempotency_and_human_guard(env):
    client = env["client"]
    h_rw1 = {"Authorization": f"Bearer {env['tok_org1_rw']}"}
    h_ro1 = {"Authorization": f"Bearer {env['tok_org1_ro']}"}
    h_rw2 = {"Authorization": f"Bearer {env['tok_org2_rw']}"}
    h_no = {"Authorization": f"Bearer {env['tok_no_scope']}"}

    # Scope enforcement
    assert client.get("/api/v1/compliance/risk-waivers", headers=h_no).status_code == 403

    exp_60d = (dt.datetime.now(dt.timezone.utc).date() + dt.timedelta(days=60)).isoformat()

    # Read-only token cannot POST
    r_ro_post = client.post(
        "/api/v1/compliance/risk-waivers",
        headers=h_ro1,
        json={
            "title": "RO token attempt",
            "policy_or_control_ref": "NIST CM-6",
            "compensating_controls": "Host firewall",
            "expires_at": exp_60d,
        },
    )
    assert r_ro_post.status_code == 403

    # Human-in-UI guard: API cannot directly approve/reject/revoke
    r_human = client.post(
        "/api/v1/compliance/risk-waivers",
        headers=h_rw1,
        json={
            "title": "API self-approval attempt",
            "policy_or_control_ref": "NIST CM-6",
            "compensating_controls": "Host firewall",
            "expires_at": exp_60d,
            "status": "approved",
        },
    )
    assert r_human.status_code == 403

    # Missing compensating_controls -> 400
    r_bad = client.post(
        "/api/v1/compliance/risk-waivers",
        headers=h_rw1,
        json={
            "title": "Missing controls",
            "policy_or_control_ref": "NIST CM-6",
            "compensating_controls": "",
            "expires_at": exp_60d,
        },
    )
    assert r_bad.status_code == 400

    # Valid POST with Idempotency-Key -> 201, replay -> 200 with Idempotency-Replayed: true
    idem_hdrs = {**h_rw1, "Idempotency-Key": "rw-idem-001"}
    payload = {
        "title": "API-created SSH cipher exception",
        "policy_or_control_ref": "NIST SC-13",
        "scope_assets": "legacy-switch-04",
        "risk_severity": "medium",
        "business_justification": "Hardware replacement scheduled Q3",
        "compensating_controls": "Jump host only + strict source-IP ACL + syslog monitoring",
        "expires_at": exp_60d,
    }
    r1 = client.post("/api/v1/compliance/risk-waivers", headers=idem_hdrs, json=payload)
    assert r1.status_code == 201, r1.text
    assert r1.headers.get("x-api-version") == "1"
    assert r1.headers.get("x-request-id")
    d1 = r1.json()
    assert d1.get("replayed") is False, f"unexpected d1={d1}"
    assert d1["item"]["status"] == "pending"
    assert d1["item"]["expiry_bucket"] == "active"

    r2 = client.post("/api/v1/compliance/risk-waivers", headers=idem_hdrs, json=payload)
    assert r2.status_code == 200, r2.text
    assert r2.headers.get("idempotency-replayed") == "true"
    d2 = r2.json()
    assert d2["replayed"] is True
    assert d2["item"]["id"] == d1["item"]["id"]

    # GET listing + summary + tenant isolation
    r_list1 = client.get("/api/v1/compliance/risk-waivers", headers=h_ro1)
    assert r_list1.status_code == 200
    assert r_list1.headers.get("x-api-version") == "1"
    assert r_list1.headers.get("x-request-id")
    l1 = r_list1.json()
    assert l1["items"]
    assert all(it["org_id"] == 1 for it in l1["items"])
    assert l1["summary"]["total"] == len(l1["items"])
    assert l1["summary"]["evidence_emitted"] >= 1
    assert l1["summary"]["bucket_active"] >= 1

    # Cross-tenant GET org_id=2 with org 1 token -> 403
    assert client.get("/api/v1/compliance/risk-waivers?org_id=2", headers=h_ro1).status_code == 403

    # Org 2 token sees only Org 2 waivers
    r_list2 = client.get("/api/v1/compliance/risk-waivers", headers=h_rw2)
    assert r_list2.status_code == 200
    l2 = r_list2.json()
    assert l2["items"]
    assert all(it["org_id"] == 2 for it in l2["items"])

"""Comprehensive test suite for Security Awareness & Role-Based Training Tracker (NIST AT-2 / AT-3)."""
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
from datetime import datetime, timedelta, timezone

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
            (org_id, name, cid, db.hashpw(sec), scopes, "training-test", db.now()),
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
    body = re.sub(r"<head.*?</head>", "", html, flags=re.S | re.I)
    assert not re.search(r"\b(?:B-\d{2}|E-\d{2}|RS-\d{3})\b", body), "Internal tracker ID leaked into visible HTML"


def _ensure_user(db, username: str, password: str, org_id: int, group_name: str, member_role: str = "tenant_admin") -> None:
    with db.conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
            "VALUES(?,?,?,?,?,'local',0,0,0,1)",
            (username, db.hashpw(password), username, f"{username}@example.test", group_name),
        )
        c.execute("DELETE FROM org_members WHERE username=?", (username,))
        c.execute(
            "INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(?,?,?)",
            (org_id, username, member_role),
        )


@pytest.fixture(scope="module")
def trn_env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit_v061_trn_")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    from fastapi.testclient import TestClient
    from app import db, main, p4
    from app.p4 import security_training, tenancy

    db.init()
    p4.init13()
    security_training.migrate()

    org_a = 931
    org_b = 932
    today = datetime.now(timezone.utc).date()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, 'Training Alpha Org')", (org_a,))
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, 'Training Beta Org')", (org_b,))
        c.execute("DELETE FROM training_completions WHERE org_id IN (?, ?)", (org_a, org_b))
        c.execute("DELETE FROM training_courses WHERE org_id IN (?, ?)", (org_a, org_b))
        c.execute("DELETE FROM training_import_runs WHERE org_id IN (?, ?)", (org_a, org_b))
        c.execute("DELETE FROM conmon_poam_links WHERE org_id IN (?, ?) AND source_key LIKE 'training:%'", (org_a, org_b))

        # Seed courses in Org A and Org B
        c_at2 = security_training.create_training_course(
            c,
            org_a,
            course_code="AT2-ANNUAL",
            title="Annual Security Awareness",
            control_id="AT-2",
            role_scope="all_personnel",
            renewal_days=365,
            actor="seed",
        )
        c_at3 = security_training.create_training_course(
            c,
            org_a,
            course_code="AT3-PRIV-ADMIN",
            title="Privileged Administrator Security",
            control_id="AT-3",
            role_scope="privileged_admin",
            renewal_days=365,
            actor="seed",
        )
        c_org_b = security_training.create_training_course(
            c,
            org_b,
            course_code="AT2-BETA",
            title="Beta Org Awareness",
            control_id="AT-2",
            role_scope="all_personnel",
            renewal_days=365,
            actor="seed",
        )

        # Seed completions across all 4 expiry buckets in Org A
        r_overdue_at2 = security_training.record_training_completion(
            c,
            org_a,
            course_id=c_at2["id"],
            learner_name="=CMD|'/C calc'!A0",
            learner_email="formula.user@example.test",
            department="Operations",
            role_category="general",
            completed_at=(today - timedelta(days=400)).isoformat(),
            expires_at=(today - timedelta(days=15)).isoformat(),
            score_pct=88,
            certificate_ref="CERT-OV-AT2",
            actor="seed",
        )["completion"]

        r_overdue_at3 = security_training.record_training_completion(
            c,
            org_a,
            course_id=c_at3["id"],
            learner_name="Morgan Vance",
            learner_email="morgan.vance@example.test",
            department="Platform Engineering",
            role_category="privileged_admin",
            completed_at=(today - timedelta(days=390)).isoformat(),
            expires_at=(today - timedelta(days=5)).isoformat(),
            score_pct=94,
            certificate_ref="CERT-OV-AT3",
            actor="seed",
        )["completion"]

        r_due30 = security_training.record_training_completion(
            c,
            org_a,
            course_id=c_at2["id"],
            learner_name="Casey Lin",
            learner_email="casey.lin@example.test",
            department="Finance",
            role_category="general",
            completed_at=(today - timedelta(days=350)).isoformat(),
            expires_at=(today + timedelta(days=15)).isoformat(),
            score_pct=91,
            certificate_ref="CERT-30D",
            actor="seed",
        )["completion"]

        r_due90 = security_training.record_training_completion(
            c,
            org_a,
            course_id=c_at3["id"],
            learner_name="Jordan Reyes",
            learner_email="jordan.reyes@example.test",
            department="AppSec",
            role_category="developer",
            completed_at=(today - timedelta(days=305)).isoformat(),
            expires_at=(today + timedelta(days=60)).isoformat(),
            score_pct=96,
            certificate_ref="CERT-90D",
            actor="seed",
        )["completion"]

        r_current = security_training.record_training_completion(
            c,
            org_a,
            course_id=c_at2["id"],
            learner_name="Taylor Brooks",
            learner_email="taylor.brooks@example.test",
            department="Security",
            role_category="security_analyst",
            completed_at=(today - timedelta(days=30)).isoformat(),
            expires_at=(today + timedelta(days=335)).isoformat(),
            score_pct=100,
            certificate_ref="CERT-CURR",
            actor="seed",
        )["completion"]

        # Seed isolated Org B completion
        r_org_b = security_training.record_training_completion(
            c,
            org_b,
            course_id=c_org_b["id"],
            learner_name="Beta Isolated Learner",
            learner_email="beta.only@example.test",
            department="BetaOps",
            role_category="general",
            completed_at=(today - timedelta(days=10)).isoformat(),
            expires_at=(today + timedelta(days=355)).isoformat(),
            score_pct=99,
            certificate_ref="CERT-BETA",
            actor="seed",
        )["completion"]

    _ensure_user(db, "trn_isso_a", "TrnPass!2026a", org_a, "ISSO", "tenant_admin")
    _ensure_user(db, "trn_isso_b", "TrnPass!2026b", org_b, "ISSO", "tenant_admin")
    _ensure_user(db, "trn_unauth_a", "TrnPass!2026u", org_a, "Helpdesk", "member")

    client = TestClient(main.app)
    tok_a = _make_token(client, db, "trn_org_a", org_a, "compliance:read compliance:write")
    tok_b = _make_token(client, db, "trn_org_b", org_b, "compliance:read compliance:write")

    return {
        "app": main.app,
        "db": db,
        "tenancy": tenancy,
        "mod": security_training,
        "client": client,
        "org_a": org_a,
        "org_b": org_b,
        "today": today,
        "c_at2": c_at2,
        "c_at3": c_at3,
        "r_overdue_at2": r_overdue_at2,
        "r_overdue_at3": r_overdue_at3,
        "r_due30": r_due30,
        "r_due90": r_due90,
        "r_current": r_current,
        "r_org_b": r_org_b,
        "tok_a": tok_a,
        "tok_b": tok_b,
    }


def test_tenancy_registration_and_expiry_classification(trn_env):
    mod = trn_env["mod"]
    ten = trn_env["tenancy"]
    db = trn_env["db"]
    org_a = trn_env["org_a"]
    org_b = trn_env["org_b"]

    for tbl in ("training_courses", "training_completions", "training_import_runs"):
        assert tbl in ten.ORG_TABLES

    with db.conn() as c:
        reg_a = mod.build_training_register(c, org_a)
        reg_b = mod.build_training_register(c, org_b)

    s = reg_a["summary"]
    assert s["active_courses"] == 2
    assert s["completions_tracked"] == 5
    assert s["overdue_count"] == 2
    assert s["due_30d_count"] == 1
    assert s["due_90d_count"] == 1
    assert s["current_count"] == 1
    assert s["at_risk_count"] == 4
    assert s["at3_overdue_count"] == 1
    assert s["current_pct"] == 20.0

    by_id = {x["id"]: x for x in reg_a["all_completions"]}
    # AT-2 general overdue -> high / P0-Overdue
    assert by_id[trn_env["r_overdue_at2"]["id"]]["bucket"] == "overdue"
    assert by_id[trn_env["r_overdue_at2"]["id"]]["severity"] == "high"
    assert by_id[trn_env["r_overdue_at2"]["id"]]["priority"] == "P0-Overdue"
    # AT-3 privileged_admin overdue -> critical / P0-Overdue
    assert by_id[trn_env["r_overdue_at3"]["id"]]["bucket"] == "overdue"
    assert by_id[trn_env["r_overdue_at3"]["id"]]["severity"] == "critical"
    assert by_id[trn_env["r_overdue_at3"]["id"]]["priority"] == "P0-Overdue"
    # due_30d -> medium / P1-30d
    assert by_id[trn_env["r_due30"]["id"]]["bucket"] == "due_30d"
    assert by_id[trn_env["r_due30"]["id"]]["severity"] == "medium"
    assert by_id[trn_env["r_due30"]["id"]]["priority"] == "P1-30d"
    # due_90d -> low / P2-90d
    assert by_id[trn_env["r_due90"]["id"]]["bucket"] == "due_90d"
    assert by_id[trn_env["r_due90"]["id"]]["severity"] == "low"
    assert by_id[trn_env["r_due90"]["id"]]["priority"] == "P2-90d"
    # current -> info / P3-Current
    assert by_id[trn_env["r_current"]["id"]]["bucket"] == "current"
    assert by_id[trn_env["r_current"]["id"]]["severity"] == "info"
    assert by_id[trn_env["r_current"]["id"]]["priority"] == "P3-Current"

    # Org isolation
    names_a = {x["learner_name"] for x in reg_a["all_completions"]}
    names_b = {x["learner_name"] for x in reg_b["all_completions"]}
    assert "Beta Isolated Learner" not in names_a
    assert "Beta Isolated Learner" in names_b
    assert "Morgan Vance" not in names_b

    # Filters
    with db.conn() as c:
        f_at_risk = mod.build_training_register(c, org_a, bucket="at_risk")
        f_at3 = mod.build_training_register(c, org_a, control_id="AT-3")
        f_role = mod.build_training_register(c, org_a, role_category="developer")
        f_q = mod.build_training_register(c, org_a, q="Morgan")
    assert len(f_at_risk["completions"]) == 4
    assert len(f_at3["completions"]) == 2
    assert len(f_role["completions"]) == 1
    assert len(f_q["completions"]) == 1


def test_ui_rbac_csp_exports_and_formula_safety(trn_env):
    app = trn_env["app"]

    # Unauthorized role gets 403
    unauth = _login_client(app, "trn_unauth_a", "TrnPass!2026u")
    r_403 = unauth.get("/compliance/security-training")
    assert r_403.status_code == 403

    # Authorized ISSO gets 200 with strict CSP + WCAG
    isso = _login_client(app, "trn_isso_a", "TrnPass!2026a")
    r_ui = isso.get("/compliance/security-training")
    assert r_ui.status_code == 200
    _assert_strict_csp_and_wcag(r_ui.text)
    assert "Morgan Vance" in r_ui.text
    assert "Beta Isolated Learner" not in r_ui.text

    # Formula-safe CSV export
    r_csv = isso.get("/compliance/security-training/export.csv")
    assert r_csv.status_code == 200
    assert "text/csv" in r_csv.headers["content-type"]
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    assert len(rows) == 5
    formula_rows = [row for row in rows if "calc" in row["learner_name"]]
    assert len(formula_rows) == 1
    assert formula_rows[0]["learner_name"].startswith("'=CMD"), f"Formula not escaped: {formula_rows[0]['learner_name']}"

    # Canonical SHA-256 JSON export
    r_json = isso.get("/compliance/security-training/export.json")
    assert r_json.status_code == 200
    payload = r_json.json()
    digest = payload.pop("sha256")
    assert len(digest) == 64
    recomputed = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    ).hexdigest()
    assert digest == recomputed

    # Offline ReportLab PDF export
    r_pdf = isso.get("/compliance/security-training/export.pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"] == "application/pdf"
    assert r_pdf.content.startswith(b"%PDF-")
    assert len(r_pdf.content) > 1000


def test_bounded_csv_roster_import_provenance_413_and_400(trn_env):
    app = trn_env["app"]
    db = trn_env["db"]
    org_a = trn_env["org_a"]
    today = trn_env["today"]

    isso = _login_client(app, "trn_isso_a", "TrnPass!2026a")
    csrf = _extract_csrf(isso.get("/compliance/security-training").text)

    # 1. Valid CSV import (auto-creates course + computes expires_at when omitted)
    comp_date = (today - timedelta(days=20)).isoformat()
    csv_body = (
        "learner_name,learner_email,course_code,control_id,role_category,department,completed_at,expires_at,score_pct,certificate_ref\n"
        f"Riley Chen,riley.chen@example.test,AT3-IR-2026,AT-3,incident_responder,SOC,{comp_date},,97,CERT-CSV-1\n"
        f"Sam Patel,sam.patel@example.test,AT2-ANNUAL,AT-2,general,IT,{comp_date},,92,CERT-CSV-2\n"
    ).encode("utf-8")
    expected_sha = hashlib.sha256(csv_body).hexdigest()

    r_ok = isso.post(
        "/compliance/security-training/import-csv",
        files={"file": ("q4_roster.csv", csv_body, "text/csv")},
        headers={"X-CSRF-Token": csrf},
        follow_redirects=False,
    )
    assert r_ok.status_code == 303, r_ok.text

    with db.conn() as c:
        run = c.execute(
            "SELECT * FROM training_import_runs WHERE org_id=? ORDER BY id DESC LIMIT 1",
            (org_a,),
        ).fetchone()
        assert run is not None
        assert run["rows_imported"] == 2
        assert run["rows_skipped"] == 0
        assert run["sha256"] == expected_sha
        new_course = c.execute(
            "SELECT * FROM training_courses WHERE org_id=? AND course_code='AT3-IR-2026'",
            (org_a,),
        ).fetchone()
        assert new_course is not None
        assert new_course["control_id"] == "AT-3"
        riley = c.execute(
            "SELECT * FROM training_completions WHERE org_id=? AND learner_name='Riley Chen'",
            (org_a,),
        ).fetchone()
        assert riley is not None
        expected_exp = (today - timedelta(days=20) + timedelta(days=365)).isoformat()
        assert riley["expires_at"] == expected_exp
        assert riley["source"] == "csv_import"

    # 2. Oversize CSV (> 5 MiB) -> HTTP 413
    oversize = b"learner_name,course_code,completed_at\n" + (b"A" * (5 * 1024 * 1024 + 64))
    r_413 = isso.post(
        "/compliance/security-training/import-csv",
        files={"file": ("huge.csv", oversize, "text/csv")},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_413.status_code == 413, f"Expected 413, got {r_413.status_code}"

    # 3. Empty CSV -> HTTP 400
    r_empty = isso.post(
        "/compliance/security-training/import-csv",
        files={"file": ("empty.csv", b"   \n", "text/csv")},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_empty.status_code == 400

    # 4. Malformed CSV (missing required columns) -> HTTP 400
    r_bad = isso.post(
        "/compliance/security-training/import-csv",
        files={"file": ("bad.csv", b"foo,bar\n1,2\n", "text/csv")},
        headers={"X-CSRF-Token": csrf},
    )
    assert r_bad.status_code == 400


def test_poam_promotion_dedupe_and_evidence_vault_emission(trn_env):
    app = trn_env["app"]
    db = trn_env["db"]
    org_a = trn_env["org_a"]
    mod = trn_env["mod"]

    isso = _login_client(app, "trn_isso_a", "TrnPass!2026a")
    csrf = _extract_csrf(isso.get("/compliance/security-training").text)

    # Promote single overdue completion via UI POST
    target_id = trn_env["r_overdue_at3"]["id"]
    r_p1 = isso.post(
        "/compliance/security-training/promote",
        data={"completion_id": str(target_id), "csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_p1.status_code == 303

    # Re-promoting same completion is idempotently skipped via conmon_poam_links
    with db.conn() as c:
        res_dup = mod.promote_training_to_poam(c, org_a, actor="trn_isso_a", completion_id=target_id)
        assert res_dup["promoted_count"] == 0
        assert res_dup["skipped_existing"] == 1
        link = c.execute(
            "SELECT * FROM conmon_poam_links WHERE org_id=? AND source_key=?",
            (org_a, f"training:{target_id}"),
        ).fetchone()
        assert link is not None
        poam_row = c.execute("SELECT * FROM poam_items WHERE id=?", (link["poam_id"],)).fetchone()
        assert poam_row is not None
        assert poam_row["security_control"] == "AT-3"

    # Emit SHA-256 AT-2/AT-3 evidence snapshot
    r_ev = isso.post(
        "/compliance/security-training/evidence",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )
    assert r_ev.status_code == 303

    with db.conn() as c:
        ev_row = c.execute(
            "SELECT * FROM auto_evidence_events WHERE org_id=? AND event_type='security_training' ORDER BY id DESC LIMIT 1",
            (org_a,),
        ).fetchone()
        assert ev_row is not None
        assert len(ev_row["sha256"]) == 64
        art_id = ev_row["evidence_artifact_id"]
        assert art_id is not None
        art = c.execute("SELECT * FROM evidence_vault_artifacts WHERE id=?", (art_id,)).fetchone()
        assert art is not None
        links = c.execute(
            "SELECT control_id FROM evidence_vault_links WHERE artifact_id=?",
            (art_id,),
        ).fetchall()
        linked_ctrls = {r["control_id"] for r in links}
        assert "AT-2" in linked_ctrls
        assert "AT-3" in linked_ctrls


def test_api_v1_get_post_idempotency_and_tenant_isolation(trn_env):
    client = trn_env["client"]
    tok_a = trn_env["tok_a"]
    tok_b = trn_env["tok_b"]
    org_a = trn_env["org_a"]
    org_b = trn_env["org_b"]
    today = trn_env["today"]

    # GET list for Org A
    r_get = client.get(
        "/api/v1/compliance/security-training",
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert r_get.status_code == 200, r_get.text
    body = r_get.json()
    assert "items" in body and "summary" in body
    assert all(item["org_id"] == org_a for item in body["items"])
    assert body["summary"]["completions_tracked"] >= 5

    # Cross-tenant GET rejected with 403
    r_xget = client.get(
        f"/api/v1/compliance/security-training?org_id={org_b}",
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert r_xget.status_code == 403

    # POST create with Idempotency-Key -> 201, replay -> 200 + Idempotent-Replayed: true
    idem = f"trn-idem-{os.urandom(6).hex()}"
    post_payload = {
        "course_code": "AT3-DEV-SEC",
        "course_title": "Secure Coding Role Training",
        "control_id": "AT-3",
        "role_scope": "developer",
        "renewal_days": 180,
        "learner_name": "Devon Kim",
        "learner_email": "devon.kim@example.test",
        "department": "Engineering",
        "role_category": "developer",
        "completed_at": today.isoformat(),
        "score_pct": 95,
        "certificate_ref": "CERT-API-1",
    }
    r_p1 = client.post(
        "/api/v1/compliance/security-training",
        json=post_payload,
        headers={"Authorization": f"Bearer {tok_a}", "Idempotency-Key": idem},
    )
    assert r_p1.status_code == 201, r_p1.text
    created = r_p1.json()
    assert created["completion"]["learner_name"] == "Devon Kim"
    assert created["completion"]["source"] == "api"
    assert created["completion"]["bucket"] == "current"
    assert created["idempotent_replay"] is False

    r_p2 = client.post(
        "/api/v1/compliance/security-training",
        json=post_payload,
        headers={"Authorization": f"Bearer {tok_a}", "Idempotency-Key": idem},
    )
    assert r_p2.status_code == 200, r_p2.text
    assert r_p2.headers.get("Idempotent-Replayed") == "true"
    assert r_p2.json()["completion"]["id"] == created["completion"]["id"]

    # Validation error -> 422 ErrorEnvelope
    r_422 = client.post(
        "/api/v1/compliance/security-training",
        json={**post_payload, "control_id": "AT-99"},
        headers={"Authorization": f"Bearer {tok_a}"},
    )
    assert r_422.status_code == 422

    # Cross-tenant POST -> 403
    r_xpost = client.post(
        "/api/v1/compliance/security-training",
        json={**post_payload, "org_id": org_a},
        headers={"Authorization": f"Bearer {tok_b}"},
    )
    assert r_xpost.status_code == 403

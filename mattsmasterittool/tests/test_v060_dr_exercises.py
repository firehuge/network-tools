"""Comprehensive test suite for Business Continuity & DR Exercise / RTO-RPO Tracker (NIST CP-4 / ISO 22301)."""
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
from types import SimpleNamespace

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
            (org_id, name, cid, db.hashpw(sec), scopes, "dr-test", db.now()),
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
def dr_env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit_v060_dr_")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    from fastapi.testclient import TestClient
    from app import db, main, p4
    from app.p4 import dr_exercises

    db.init()
    p4.init13()
    dr_exercises.migrate()

    org_a = 921
    org_b = 922
    today = datetime.now(timezone.utc).date()
    recent_dt = (today - timedelta(days=10)).isoformat()
    old_dt = (today - timedelta(days=250)).isoformat()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, 'DR Alpha Org')", (org_a,))
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, 'DR Beta Org')", (org_b,))

        # Clean any prior test rows for org_a / org_b
        c.execute("DELETE FROM dr_exercises WHERE org_id IN (?, ?)", (org_a, org_b))
        c.execute("DELETE FROM dr_service_targets WHERE org_id IN (?, ?)", (org_a, org_b))
        c.execute("DELETE FROM conmon_poam_links WHERE org_id IN (?, ?)", (org_a, org_b))
        c.execute("DELETE FROM backup_restore_tests WHERE org_id IN (?, ?)", (org_a, org_b))

        # Seed an asset and CP-9 backup_restore_tests in Org A and Org B
        cur_a = c.execute(
            "INSERT INTO assets(org_id, name, type, ip) VALUES(?,?,?,?)",
            (org_a, "core-idp-01.example.test", "server", "198.51.100.10"),
        )
        asset_a = int(cur_a.lastrowid)

        cur_br_a = c.execute(
            "INSERT INTO backup_restore_tests("
            "org_id, backup_name, backup_sha256, backup_format, status, integrity_ok, "
            "integrity_detail, table_count, parity_status, parity_json, audit_chain_status, "
            "audit_rows_checked, duration_ms, scratch_cleaned, evidence_sha256, actor, created_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                org_a, "mmit-nightly-alpha.tar.gz", "a" * 64, "tar.gz", "pass", 1,
                "ok", 42, "pass", "{}", "valid", 10, 1200, 1, "b" * 64, "seed", db.now(),
            ),
        )
        br_a = int(cur_br_a.lastrowid)

        cur_br_b = c.execute(
            "INSERT INTO backup_restore_tests("
            "org_id, backup_name, backup_sha256, backup_format, status, integrity_ok, "
            "integrity_detail, table_count, parity_status, parity_json, audit_chain_status, "
            "audit_rows_checked, duration_ms, scratch_cleaned, evidence_sha256, actor, created_at"
            ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                org_b, "mmit-nightly-beta.tar.gz", "c" * 64, "tar.gz", "pass", 1,
                "ok", 42, "pass", "{}", "valid", 10, 900, 1, "d" * 64, "seed", db.now(),
            ),
        )
        br_b = int(cur_br_b.lastrowid)

        # Org A targets
        t_met = dr_exercises.create_dr_target(
            c, org_a,
            service_name="Core Identity Provider",
            asset_id=asset_a,
            tier="tier0_mission_critical",
            target_rto_minutes=30,
            target_rpo_minutes=15,
            test_cadence_days=90,
            recovery_site="DR-East-1",
            owner_name="Alice SRE",
            actor="seed",
        )
        t_breach = dr_exercises.create_dr_target(
            c, org_a,
            service_name="ERP Billing Ledger",
            tier="tier1_high",
            target_rto_minutes=60,
            target_rpo_minutes=15,
            test_cadence_days=180,
            recovery_site="DR-West-2",
            owner_name="Bob DB",
            actor="seed",
        )
        t_overdue = dr_exercises.create_dr_target(
            c, org_a,
            service_name="Legacy Archive Portal",
            tier="tier2_standard",
            target_rto_minutes=240,
            target_rpo_minutes=60,
            test_cadence_days=90,
            recovery_site="DR-Central",
            owner_name="Cara Ops",
            actor="seed",
        )
        t_never = dr_exercises.create_dr_target(
            c, org_a,
            service_name="Never-Tested Telemetry Bus",
            tier="tier3_low",
            target_rto_minutes=480,
            target_rpo_minutes=120,
            test_cadence_days=180,
            recovery_site="DR-Central",
            owner_name="Dan Eng",
            actor="seed",
        )
        # Org B target (strict isolation)
        t_beta = dr_exercises.create_dr_target(
            c, org_b,
            service_name="Beta Isolated Service",
            tier="tier0_mission_critical",
            target_rto_minutes=15,
            target_rpo_minutes=5,
            test_cadence_days=90,
            recovery_site="Beta-DR",
            owner_name="Beta Owner",
            actor="seed",
        )

    # Log exercises covering all 5 SLA statuses + formula injection payload + CP-9 link
    ex_met = dr_exercises.log_dr_exercise(
        org_a,
        target_id=t_met["id"],
        exercise_type="backup_restore",
        executed_at=recent_dt,
        actual_rto_minutes=22,
        actual_rpo_minutes=10,
        outcome="passed",
        backup_restore_test_id=br_a,
        participants="Alice SRE, ISSO Lead",
        findings_summary="=CMD|'/C calc'!A0 clean failover and restore",
        remediation_notes="None",
        actor="seed",
    )
    ex_rto = dr_exercises.log_dr_exercise(
        org_a,
        target_id=t_breach["id"],
        exercise_type="failover_drill",
        executed_at=recent_dt,
        actual_rto_minutes=95,
        actual_rpo_minutes=10,
        outcome="passed_with_findings",
        participants="Bob DB",
        findings_summary="DNS propagation delayed failover",
        remediation_notes="Lower DNS TTL to 60s",
        actor="seed",
    )
    ex_rpo = dr_exercises.log_dr_exercise(
        org_a,
        target_id=t_breach["id"],
        exercise_type="walkthrough",
        executed_at=recent_dt,
        actual_rto_minutes=45,
        actual_rpo_minutes=40,
        outcome="passed_with_findings",
        participants="Bob DB",
        findings_summary="Async replication lag exceeded RPO",
        actor="seed",
    )
    ex_both = dr_exercises.log_dr_exercise(
        org_a,
        target_id=t_breach["id"],
        exercise_type="full_cutover",
        executed_at=recent_dt,
        actual_rto_minutes=120,
        actual_rpo_minutes=45,
        outcome="passed_with_findings",
        participants="Bob DB, NetOps",
        findings_summary="Both RTO and RPO exceeded during cutover",
        actor="seed",
    )
    ex_failed = dr_exercises.log_dr_exercise(
        org_a,
        target_id=t_overdue["id"],
        exercise_type="tabletop",
        executed_at=old_dt,
        actual_rto_minutes=10,
        actual_rpo_minutes=5,
        outcome="failed",
        participants="Cara Ops",
        findings_summary="Runbook missing storage unlock procedure",
        actor="seed",
    )
    ex_beta = dr_exercises.log_dr_exercise(
        org_b,
        target_id=t_beta["id"],
        exercise_type="failover_drill",
        executed_at=recent_dt,
        actual_rto_minutes=12,
        actual_rpo_minutes=3,
        outcome="passed",
        backup_restore_test_id=br_b,
        participants="Beta Team",
        findings_summary="Beta secret exercise",
        actor="seed",
    )

    _ensure_user(db, "dr_isso_a", "DrPassA!2026", org_a, "ISSO")
    _ensure_user(db, "dr_helpdesk_a", "DrHelpA!2026", org_a, "Helpdesk", member_role="member")

    client = TestClient(main.app)
    tok_a_read = _make_token(client, db, "dr_a_read", org_a, "compliance:read")
    tok_a_write = _make_token(client, db, "dr_a_write", org_a, "compliance:read compliance:write")
    tok_b_read = _make_token(client, db, "dr_b_read", org_b, "compliance:read")

    return SimpleNamespace(
        app=main.app,
        db=db,
        mod=dr_exercises,
        client=client,
        org_a=org_a,
        org_b=org_b,
        asset_a=asset_a,
        br_a=br_a,
        br_b=br_b,
        t_met=t_met,
        t_breach=t_breach,
        t_overdue=t_overdue,
        t_never=t_never,
        t_beta=t_beta,
        ex_met=ex_met,
        ex_rto=ex_rto,
        ex_rpo=ex_rpo,
        ex_both=ex_both,
        ex_failed=ex_failed,
        ex_beta=ex_beta,
        tok_a_read=tok_a_read,
        tok_a_write=tok_a_write,
        tok_b_read=tok_b_read,
    )


def test_sla_evaluator_and_overdue_cadence(dr_env):
    m = dr_env.mod
    assert m.evaluate_dr_sla(30, 15, 30, 15, "passed") == "met"
    assert m.evaluate_dr_sla(30, 15, 31, 15, "passed") == "rto_breach"
    assert m.evaluate_dr_sla(30, 15, 30, 16, "passed") == "rpo_breach"
    assert m.evaluate_dr_sla(30, 15, 45, 20, "passed_with_findings") == "both_breach"
    assert m.evaluate_dr_sla(30, 15, 10, 5, "failed") == "failed"

    assert dr_env.ex_met["exercise"]["sla_status"] == "met"
    assert dr_env.ex_rto["exercise"]["sla_status"] == "rto_breach"
    assert dr_env.ex_rpo["exercise"]["sla_status"] == "rpo_breach"
    assert dr_env.ex_both["exercise"]["sla_status"] == "both_breach"
    assert dr_env.ex_failed["exercise"]["sla_status"] == "failed"

    with dr_env.db.conn() as c:
        reg = m.build_dr_register(c, dr_env.org_a)
    by_id = {t["id"]: t for t in reg["all_targets"]}
    assert by_id[dr_env.t_met["id"]]["overdue"] is False
    assert by_id[dr_env.t_met["id"]]["latest_cp9_id"] == dr_env.br_a
    assert by_id[dr_env.t_met["id"]]["latest_cp9_status"] == "pass"
    assert by_id[dr_env.t_overdue["id"]]["overdue"] is True
    assert by_id[dr_env.t_overdue["id"]]["days_since_last_test"] >= 200
    assert by_id[dr_env.t_never["id"]]["overdue"] is True
    assert by_id[dr_env.t_never["id"]]["days_since_last_test"] is None
    assert reg["summary"]["overdue_targets"] == 2
    assert reg["summary"]["linked_cp9_count"] == 1
    assert reg["summary"]["breach_count"] == 4


def test_cross_org_cp9_link_rejected(dr_env):
    with pytest.raises(ValueError, match="organization scope"):
        dr_env.mod.log_dr_exercise(
            dr_env.org_a,
            target_id=dr_env.t_met["id"],
            exercise_type="backup_restore",
            actual_rto_minutes=15,
            actual_rpo_minutes=5,
            outcome="passed",
            backup_restore_test_id=dr_env.br_b,
            actor="tester",
        )


def test_cp4_and_cp9_evidence_vault_emission(dr_env):
    ev = dr_env.ex_met["evidence"]
    ex = dr_env.ex_met["exercise"]
    assert ev["evidence_artifact_id"] is not None
    assert len(ev["sha256"]) == 64
    assert ex["evidence_artifact_id"] == ev["evidence_artifact_id"]
    assert ex["evidence_sha256"] == ev["sha256"]

    with dr_env.db.conn() as c:
        art = c.execute(
            "SELECT id, org_id, sha256 FROM evidence_vault_artifacts WHERE id=?",
            (ev["evidence_artifact_id"],),
        ).fetchone()
        assert art is not None
        assert int(art["org_id"]) == dr_env.org_a

        links = [
            r["control_id"]
            for r in c.execute(
                "SELECT control_id FROM evidence_vault_links WHERE artifact_id=?",
                (ev["evidence_artifact_id"],),
            ).fetchall()
        ]
        assert "CP-4" in links
        assert "CP-9" in links

        aev = c.execute(
            "SELECT event_type, sha256 FROM auto_evidence_events WHERE org_id=? AND source_id=?",
            (dr_env.org_a, f"dr-exercise-{ex['id']}"),
        ).fetchone()
        assert aev is not None
        assert aev["event_type"] == "dr_exercise"
        assert aev["sha256"] == ev["sha256"]


def test_poam_promotion_and_dedupe(dr_env):
    skey_breach = f"dr:{dr_env.t_breach['id']}:{dr_env.ex_rto['exercise']['id']}"
    skey_overdue = f"dr:{dr_env.t_overdue['id']}:overdue"
    with dr_env.db.conn() as c:
        r1 = dr_env.mod.promote_dr_to_poam(
            c, dr_env.org_a, actor="isso-test", source_keys=[skey_breach, skey_overdue],
        )
        assert r1["promoted"] == 2
        assert r1["skipped_existing"] == 0

        # Idempotent replay must not duplicate POA&Ms
        r2 = dr_env.mod.promote_dr_to_poam(
            c, dr_env.org_a, actor="isso-test", source_keys=[skey_breach, skey_overdue],
        )
        assert r2["promoted"] == 0
        assert r2["skipped_existing"] == 2


def test_ui_rbac_csp_wcag_and_exports(dr_env):
    # Unauthorized Helpdesk user -> 403
    cl_unauth = _login_client(dr_env.app, "dr_helpdesk_a", "DrHelpA!2026")
    r_403 = cl_unauth.get("/compliance/dr-exercises")
    assert r_403.status_code == 403

    # Authorized ISSO user -> 200, strict CSP & WCAG, strict org isolation
    cl = _login_client(dr_env.app, "dr_isso_a", "DrPassA!2026")
    r_ui = cl.get("/compliance/dr-exercises")
    assert r_ui.status_code == 200
    _assert_strict_csp_and_wcag(r_ui.text)
    assert "Core Identity Provider" in r_ui.text
    assert "Beta Isolated Service" not in r_ui.text

    # Formula-safe CSV export
    r_csv = cl.get("/compliance/dr-exercises/export.csv")
    assert r_csv.status_code == 200
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    assert len(rows) >= 5
    formula_rows = [r for r in rows if "calc" in r["findings_summary"]]
    assert formula_rows, "Expected formula injection test row in CSV"
    assert formula_rows[0]["findings_summary"].startswith("'=CMD"), "CSV formula injection not neutralized"
    assert all("Beta" not in r["service_name"] for r in rows)

    # Canonical SHA-256 JSON export
    r_json = cl.get("/compliance/dr-exercises/export.json")
    assert r_json.status_code == 200
    j = r_json.json()
    assert j["schema"] == "mmit.dr_exercises_report.v1"
    got_sha = j.pop("report_sha256")
    expected_sha = hashlib.sha256(
        json.dumps(j, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    assert got_sha == expected_sha
    assert all(t["service_name"] != "Beta Isolated Service" for t in j["targets"])

    # Offline ReportLab PDF export
    r_pdf = cl.get("/compliance/dr-exercises/export.pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.headers["content-type"].startswith("application/pdf")
    assert r_pdf.content.startswith(b"%PDF-")
    assert len(r_pdf.content) > 1000

    # UI POST create target + log exercise
    csrf = _extract_csrf(r_ui.text)
    r_post_t = cl.post(
        "/compliance/dr-exercises/targets",
        data={
            "csrf_token": csrf,
            "service_name": "UI Added Payroll DR",
            "tier": "tier1_high",
            "target_rto_minutes": "45",
            "target_rpo_minutes": "10",
            "test_cadence_days": "180",
            "recovery_site": "DR-North",
            "owner_name": "Eve Ops",
        },
        follow_redirects=False,
    )
    assert r_post_t.status_code == 303
    assert "UI+Added+Payroll+DR" in r_post_t.headers["location"] or "UI%20Added%20Payroll%20DR" in r_post_t.headers["location"]


def test_api_v1_get_post_idempotency_and_isolation(dr_env):
    hdr_a_r = {"Authorization": f"Bearer {dr_env.tok_a_read}"}
    hdr_a_w = {"Authorization": f"Bearer {dr_env.tok_a_write}"}
    hdr_b_r = {"Authorization": f"Bearer {dr_env.tok_b_read}"}

    # GET Org A only sees Org A
    r_get = dr_env.client.get("/api/v1/compliance/dr-exercises", headers=hdr_a_r)
    assert r_get.status_code == 200, r_get.text
    body = r_get.json()
    assert "items" in body and "summary" in body
    assert all(it["org_id"] == dr_env.org_a for it in body["items"])
    assert all(it["service_name"] != "Beta Isolated Service" for it in body["items"])

    # Filter by sla_status=rto_breach
    r_filt = dr_env.client.get("/api/v1/compliance/dr-exercises?sla_status=rto_breach", headers=hdr_a_r)
    assert r_filt.status_code == 200
    assert len(r_filt.json()["items"]) >= 1
    assert all(it["sla_status"] == "rto_breach" for it in r_filt.json()["items"])

    # Tenant isolation: Org A token requesting Org B -> 403
    r_iso = dr_env.client.get(f"/api/v1/compliance/dr-exercises?org_id={dr_env.org_b}", headers=hdr_a_r)
    assert r_iso.status_code == 403

    # Org B token only sees Org B
    r_b = dr_env.client.get("/api/v1/compliance/dr-exercises", headers=hdr_b_r)
    assert r_b.status_code == 200
    assert len(r_b.json()["items"]) == 1
    assert r_b.json()["items"][0]["service_name"] == "Beta Isolated Service"

    # POST with Idempotency-Key (inline target creation)
    idem = f"dr-idem-{os.urandom(6).hex()}"
    payload = {
        "service_name": "API Created Payments Gateway",
        "tier": "tier0_mission_critical",
        "target_rto_minutes": 30,
        "target_rpo_minutes": 5,
        "exercise_type": "failover_drill",
        "actual_rto_minutes": 25,
        "actual_rpo_minutes": 4,
        "outcome": "passed",
        "participants": "API Tester",
        "findings_summary": "Clean API failover drill",
    }
    r_p1 = dr_env.client.post(
        "/api/v1/compliance/dr-exercises",
        headers={**hdr_a_w, "Idempotency-Key": idem},
        json=payload,
    )
    assert r_p1.status_code == 201, r_p1.text
    d1 = r_p1.json()
    assert d1["idempotent_replay"] is False
    assert d1["exercise"]["sla_status"] == "met"
    assert len(d1["exercise"]["evidence_sha256"]) == 64

    # Replay with same Idempotency-Key -> 200 + Idempotent-Replayed: true, same exercise ID
    r_p2 = dr_env.client.post(
        "/api/v1/compliance/dr-exercises",
        headers={**hdr_a_w, "Idempotency-Key": idem},
        json=payload,
    )
    assert r_p2.status_code == 200, r_p2.text
    assert r_p2.headers.get("Idempotent-Replayed") == "true"
    d2 = r_p2.json()
    assert d2["idempotent_replay"] is True
    assert d2["exercise"]["id"] == d1["exercise"]["id"]

    # Validation error -> 422 ErrorEnvelope
    r_bad = dr_env.client.post(
        "/api/v1/compliance/dr-exercises",
        headers=hdr_a_w,
        json={"exercise_type": "invalid_type", "service_name": "Bad"},
    )
    assert r_bad.status_code == 422
    assert "error" in r_bad.json()

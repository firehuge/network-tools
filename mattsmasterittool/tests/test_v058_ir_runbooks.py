"""Comprehensive test suite for IR Runbooks & Tabletop Exercise Tracker (NIST IR-3 / IR-4, 0.58.0-beta.1)."""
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
            (org_id, name, cid, db.hashpw(sec), scopes, "ir-test", db.now()),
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
        tmp = tempfile.mkdtemp(prefix="mmit-v058-ir-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import ir_runbooks
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    ts = db.now()
    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(1, 'Org Alpha', ?)", (ts,))
        c.execute("INSERT OR IGNORE INTO orgs(id, name, ts) VALUES(2, 'Org Beta', ?)", (ts,))

        # Ensure users: ISSO in Org 1, Auditor in Org 1, ISSO in Org 2, unprivileged user in Org 1
        for uname, role, grp, oid, p_admin in [
            ("ir_isso_org1", "user", "ISSO", 1, 0),
            ("ir_auditor_org1", "user", "Auditor", 1, 0),
            ("ir_isso_org2", "user", "ISSO", 2, 0),
            ("ir_basic_org1", "user", "Viewer", 1, 0),
        ]:
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?, ?, ?, ?, ?, 'local', ?, 0, ?, 1)",
                (uname, db.hashpw("TestPass!2026"), uname, f"{uname}@example.test", grp, p_admin, 1 if grp == "Auditor" else 0),
            )
            c.execute(
                "INSERT OR REPLACE INTO org_members(username, org_id, role) VALUES(?, ?, ?)",
                (uname, oid, "isso" if grp == "ISSO" else "readonly"),
            )

    yield {
        "app": main_mod.app,
        "client": client,
        "db": db,
        "ir": ir_runbooks,
    }
    client.__exit__(None, None, None)


def test_default_playbooks_alphabetical_and_dfars_clock(env):
    ir = env["ir"]
    rbs = ir.ensure_default_runbooks(1)
    builtin = [r for r in rbs if r["is_builtin"]]
    titles = [r["title"] for r in builtin]
    assert titles == [
        "Credential Compromise",
        "DDoS / Service Availability",
        "Firewall Misconfiguration / Exposure",
        "Ransomware Containment & Recovery",
    ]
    assert titles == sorted(titles, key=str.lower)

    by_slug = {r["slug"]: r for r in builtin}
    assert by_slug["ransomware-containment-recovery"]["dfars_72h_applicable"] is True
    assert by_slug["credential-compromise"]["dfars_72h_applicable"] is True
    assert by_slug["firewall-misconfiguration-exposure"]["dfars_72h_applicable"] is True
    assert by_slug["ddos-service-availability"]["dfars_72h_applicable"] is False

    # Verify DFARS 72h clock calculation
    started = "2026-12-20T12:00:00Z"
    deadline = ir._compute_dfars_deadline(started, True)
    assert deadline == "2026-12-23T12:00:00Z"
    assert ir._compute_dfars_deadline(started, False) == ""

    # Clock status transitions: on_track -> urgent_lt_24h -> overdue -> completed
    assert ir._dfars_clock_info(True, deadline, "in_progress", as_of=datetime(2026, 12, 21, 0, 0, tzinfo=timezone.utc))["status"] == "on_track"
    assert ir._dfars_clock_info(True, deadline, "in_progress", as_of=datetime(2026, 12, 23, 0, 0, tzinfo=timezone.utc))["status"] == "urgent_lt_24h"
    assert ir._dfars_clock_info(True, deadline, "in_progress", as_of=datetime(2026, 12, 24, 0, 0, tzinfo=timezone.utc))["status"] == "overdue"
    assert ir._dfars_clock_info(True, deadline, "completed")["status"] == "completed"


def test_exercise_lifecycle_step_updates_and_ir3_ir4_evidence_emission(env):
    ir = env["ir"]
    db = env["db"]

    rbs = ir.ensure_default_runbooks(1)
    ransomware = next(r for r in rbs if r["slug"] == "ransomware-containment-recovery")

    # 1. Start tabletop exercise
    ex = ir.start_exercise(
        1,
        runbook_id=ransomware["id"],
        run_type="tabletop",
        title="Q4 Ransomware Tabletop",
        incident_ref="TTX-2026-01",
        facilitator="Alice ISSO",
        participants="Alice ISSO, Bob Net, Carol Server",
        actor="ir_isso_org1",
    )
    assert ex["status"] == "in_progress"
    assert ex["dfars_72h_applicable"] is True
    assert ex["dfars_deadline_at"] != ""
    assert ex["steps_total"] == 6
    assert ex["steps_completed"] == 0

    # 2. Update checklist step with owner, timestamp, and notes
    ex_u = ir.update_exercise_step(
        1,
        ex["id"],
        step_id="step-1",
        status="completed",
        owner="Alice ISSO",
        notes="Bridge opened in 7 minutes.",
        actor="ir_isso_org1",
    )
    assert ex_u["steps_completed"] == 1
    st1 = next(s for s in ex_u["checklist"] if s["step_id"] == "step-1")
    assert st1["owner"] == "Alice ISSO"
    assert st1["completed_at"] != ""
    assert st1["notes"] == "Bridge opened in 7 minutes."

    # 3. Complete tabletop with AAR -> emits SHA-256 IR-3 + IR-4 evidence
    done = ir.complete_exercise(
        1,
        ex["id"],
        aar_summary="Tabletop validated containment; token=supersecret123 should be scrubbed.",
        lessons_learned="Pre-stage VLAN quarantine ACLs.",
        follow_up_actions="Update backup verification alert routing.",
        actor="ir_isso_org1",
    )
    assert done["status"] == "completed"
    assert done["completed_at"] != ""
    assert done["evidence_artifact_id"] is not None
    assert len(done["report_sha256"]) == 64
    assert sorted(done["evidence_controls_list"]) == ["IR-3", "IR-4"]
    assert "supersecret123" not in done["aar_summary"]

    # Verify DB rows in evidence_vault_artifacts, evidence_vault_links, and auto_evidence_events
    art = db.q(
        "SELECT id, org_id, sha256, title FROM evidence_vault_artifacts WHERE id=?",
        (done["evidence_artifact_id"],),
        one=True,
    )
    assert art is not None
    assert int(art["org_id"]) == 1
    assert art["sha256"] == done["report_sha256"]

    links = db.q(
        "SELECT framework_key, control_id FROM evidence_vault_links WHERE org_id=1 AND artifact_id=?",
        (done["evidence_artifact_id"],),
    )
    linked_controls = sorted(r["control_id"] for r in links if r["framework_key"] == "nist-800-53")
    assert "IR-3" in linked_controls
    assert "IR-4" in linked_controls

    ae_row = db.q(
        "SELECT * FROM auto_evidence_events WHERE org_id=1 AND event_type='ir_exercise' AND source_id=?",
        (f"ir-exercise-{ex['id']}",),
        one=True,
    )
    assert ae_row is not None
    assert ae_row["sha256"] == done["report_sha256"]

    # Idempotent re-emission does not duplicate artifacts
    again = ir.emit_exercise_evidence(1, ex["id"], actor="ir_isso_org1")
    assert again["evidence_artifact_id"] == done["evidence_artifact_id"]
    assert again["report_sha256"] == done["report_sha256"]

    # 4. Live incident emits IR-4 (not IR-3)
    ddos = next(r for r in rbs if r["slug"] == "ddos-service-availability")
    live = ir.start_exercise(1, runbook_id=ddos["id"], run_type="live_incident", title="Edge SYN Flood", actor="ir_isso_org1")
    live_done = ir.complete_exercise(1, live["id"], aar_summary="Mitigated via upstream scrubbing.", actor="ir_isso_org1")
    assert live_done["evidence_controls_list"] == ["IR-4"]
    assert live_done["evidence_artifact_id"] is not None


def test_web_ui_csp_wcag_csrf_rbac_and_exports(env):
    app = env["app"]
    ir = env["ir"]

    # Formula-injection exercise in Org 1
    rbs = ir.ensure_default_runbooks(1)
    ex_formula = ir.start_exercise(
        1,
        runbook_id=rbs[0]["id"],
        run_type="tabletop",
        title="=SUM(1,2) Formula Test",
        facilitator="+cmd|' /C calc'!A0",
        actor="ir_isso_org1",
    )

    cl_isso1 = _login_client(app, "ir_isso_org1", "TestPass!2026")
    r = cl_isso1.get(f"/security/ir-runbooks?exercise_id={ex_formula['id']}")
    assert r.status_code == 200
    _assert_strict_csp_and_wcag(r.text)
    assert "Incident runbooks &amp; tabletops" in r.text or "Incident runbooks & tabletops" in r.text
    assert "Credential Compromise" in r.text
    assert "Ransomware Containment" in r.text

    # CSRF enforcement: POST without csrf_token must be rejected
    r_no_csrf = cl_isso1.post(
        "/security/ir-runbooks/playbook",
        data={"org_id": "1", "title": "Should Fail No CSRF"},
        follow_redirects=False,
    )
    assert r_no_csrf.status_code == 403

    # Valid CSRF POST creates custom playbook
    csrf = _extract_csrf(r.text)
    assert csrf, "Expected CSRF token on /security/ir-runbooks"
    r_pb = cl_isso1.post(
        "/security/ir-runbooks/playbook",
        data={
            "csrf_token": csrf,
            "org_id": "1",
            "title": "Cloud API Key Leak",
            "category": "identity",
            "severity": "critical",
            "dfars_72h_applicable": "1",
            "owner": "Cloud Sec",
            "description": "Rotate leaked cloud credentials.",
            "steps_text": "Detection | Confirm leaked key | SOC | Check CloudTrail\nContainment | Disable key | Cloud Sec | Revoke IAM key",
        },
        follow_redirects=False,
    )
    assert r_pb.status_code == 303

    # CSV export neutralizes spreadsheet formulas
    r_csv = cl_isso1.get("/security/ir-runbooks/export.csv")
    assert r_csv.status_code == 200
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    formula_row = next(row for row in rows if "Formula Test" in row["title"])
    assert formula_row["title"].startswith("'="), f"Unescaped formula in title: {formula_row['title']}"
    assert formula_row["facilitator"].startswith("'+"), f"Unescaped formula in facilitator: {formula_row['facilitator']}"

    # JSON export carries deterministic report_sha256
    r_json = cl_isso1.get("/security/ir-runbooks/export.json")
    assert r_json.status_code == 200
    doc = r_json.json()
    assert doc["schema"] == "mmit.ir_runbooks.export.v1"
    assert len(doc["report_sha256"]) == 64
    check_doc = {k: v for k, v in doc.items() if k != "report_sha256"}
    expected_sha = hashlib.sha256(json.dumps(check_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert doc["report_sha256"] == expected_sha

    # Offline ReportLab AAR PDF export
    r_pdf = cl_isso1.get(f"/security/ir-runbooks/exercise/{ex_formula['id']}/aar.pdf")
    assert r_pdf.status_code == 200
    assert r_pdf.headers.get("content-type", "").startswith("application/pdf")
    assert r_pdf.content.startswith(b"%PDF-")

    # RBAC: Auditor can read & export, but cannot mutate
    cl_aud1 = _login_client(app, "ir_auditor_org1", "TestPass!2026")
    r_aud_get = cl_aud1.get("/security/ir-runbooks")
    assert r_aud_get.status_code == 200
    aud_csrf = _extract_csrf(r_aud_get.text)
    r_aud_post = cl_aud1.post(
        "/security/ir-runbooks/playbook",
        data={"csrf_token": aud_csrf, "org_id": "1", "title": "Auditor Cannot Write"},
        follow_redirects=False,
    )
    assert r_aud_post.status_code == 403

    # RBAC: Unprivileged Viewer cannot read
    cl_basic = _login_client(app, "ir_basic_org1", "TestPass!2026")
    assert cl_basic.get("/security/ir-runbooks").status_code == 403


def test_strict_org_tenancy_isolation(env):
    app = env["app"]
    ir = env["ir"]

    rbs2 = ir.ensure_default_runbooks(2)
    ex_org2 = ir.start_exercise(
        2,
        runbook_id=rbs2[0]["id"],
        run_type="tabletop",
        title="Org Beta Secret Tabletop",
        actor="ir_isso_org2",
    )

    # Org 1 ISSO cannot see Org 2 exercise in UI, JSON, CSV, or PDF, nor mutate it
    cl_isso1 = _login_client(app, "ir_isso_org1", "TestPass!2026")
    r_ui = cl_isso1.get("/security/ir-runbooks")
    assert r_ui.status_code == 200
    assert "Org Beta Secret Tabletop" not in r_ui.text

    # Requesting org_id=2 as Org 1 user -> 403
    assert cl_isso1.get("/security/ir-runbooks?org_id=2").status_code == 403
    assert cl_isso1.get(f"/security/ir-runbooks/exercise/{ex_org2['id']}/aar.pdf").status_code == 404

    csrf = _extract_csrf(r_ui.text)
    r_mut = cl_isso1.post(
        f"/security/ir-runbooks/exercise/{ex_org2['id']}/step",
        data={"csrf_token": csrf, "step_id": "step-1", "status": "completed"},
        follow_redirects=False,
    )
    assert r_mut.status_code == 404


def test_rest_api_v1_get_post_idempotency_and_scopes(env):
    client = env["client"]
    db = env["db"]

    tok_read_1 = _make_token(client, db, "ir-read-1", 1, "compliance:read")
    tok_write_1 = _make_token(client, db, "ir-write-1", 1, "compliance:read compliance:write")
    tok_read_2 = _make_token(client, db, "ir-read-2", 2, "compliance:read")

    # GET /api/v1/security/ir-runbooks
    r_get = client.get("/api/v1/security/ir-runbooks", headers={"Authorization": f"Bearer {tok_read_1}"})
    assert r_get.status_code == 200, r_get.text
    assert r_get.headers.get("X-API-Version") == "1"
    assert r_get.headers.get("X-Request-Id")
    body = r_get.json()
    assert "items" in body and "summary" in body and "playbooks" in body
    assert body["summary"]["playbooks_total"] >= 4
    assert all(it["org_id"] == 1 for it in body["items"])

    # Cross-tenant org_id rejected on API
    r_forb = client.get("/api/v1/security/ir-runbooks?org_id=2", headers={"Authorization": f"Bearer {tok_read_1}"})
    assert r_forb.status_code == 403

    # Read-only token cannot POST
    r_ro = client.post(
        "/api/v1/security/ir-runbooks",
        headers={"Authorization": f"Bearer {tok_read_1}", "Idempotency-Key": "ir-ro-check-0001"},
        json={"action": "create_runbook", "title": "Should Fail"},
    )
    assert r_ro.status_code == 403

    # POST create_runbook with Idempotency-Key
    idem_rb = "ir-create-rb-0001"
    r_pb1 = client.post(
        "/api/v1/security/ir-runbooks",
        headers={"Authorization": f"Bearer {tok_write_1}", "Idempotency-Key": idem_rb},
        json={
            "action": "create_runbook",
            "title": "API Custom Supply Chain IR",
            "category": "general",
            "severity": "high",
            "dfars_72h_applicable": True,
            "owner": "ISSO",
            "steps": [{"phase": "Detection", "title": "Verify SBOM alert", "default_owner": "ISSO"}],
        },
    )
    assert r_pb1.status_code == 201, r_pb1.text
    rb_id = r_pb1.json()["runbook"]["id"]

    # Replay returns 200 + Idempotent-Replayed: true and same ID
    r_pb2 = client.post(
        "/api/v1/security/ir-runbooks",
        headers={"Authorization": f"Bearer {tok_write_1}", "Idempotency-Key": idem_rb},
        json={
            "action": "create_runbook",
            "title": "API Custom Supply Chain IR",
        },
    )
    assert r_pb2.status_code == 200
    assert r_pb2.headers.get("Idempotent-Replayed") == "true"
    assert r_pb2.json()["runbook"]["id"] == rb_id
    assert r_pb2.json()["idempotent_replay"] is True

    # POST start_exercise + complete_exercise with auto IR-3/IR-4 evidence
    r_st = client.post(
        "/api/v1/security/ir-runbooks",
        headers={"Authorization": f"Bearer {tok_write_1}", "Idempotency-Key": "ir-start-ex-0001"},
        json={
            "action": "start_exercise",
            "runbook_id": rb_id,
            "run_type": "tabletop",
            "title": "API Supply Chain Tabletop",
            "facilitator": "API ISSO",
        },
    )
    assert r_st.status_code == 201, r_st.text
    ex_id = r_st.json()["exercise"]["id"]

    r_done = client.post(
        "/api/v1/security/ir-runbooks",
        headers={"Authorization": f"Bearer {tok_write_1}", "Idempotency-Key": "ir-done-ex-0001"},
        json={
            "action": "complete_exercise",
            "exercise_id": ex_id,
            "aar_summary": "Completed via API.",
            "lessons_learned": "Maintain offline SBOM mirror.",
            "step_updates": [{"step_id": "step-1", "status": "completed", "owner": "API ISSO", "notes": "Done"}],
        },
    )
    assert r_done.status_code == 201, r_done.text
    ex_done = r_done.json()["exercise"]
    assert ex_done["status"] == "completed"
    assert ex_done["evidence_artifact_id"] is not None
    assert sorted(ex_done["evidence_controls_list"]) == ["IR-3", "IR-4"]
    assert len(ex_done["report_sha256"]) == 64

    # Org 2 API token cannot see Org 1 exercise
    r_org2 = client.get("/api/v1/security/ir-runbooks", headers={"Authorization": f"Bearer {tok_read_2}"})
    assert r_org2.status_code == 200
    assert all(it["org_id"] == 2 for it in r_org2.json()["items"])

"""Comprehensive test suite for MMIT 0.55.0-beta.1:
  Part 1: Scheduled CP-9 Backup Restore Tests + Failure Alerts
  Part 2: Automatic SHA-256 Compliance Evidence Pipeline (CM-3 / SI-2 / CP-9)
"""
from __future__ import annotations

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
from pathlib import Path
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
            (org_id, name, cid, db.hashpw(sec), scopes, "v055-test", db.now()),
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
    r2 = cl.get("/")
    m2 = re.search(r'name="csrf-token" content="([^"]+)"', r2.text)
    csrf2 = m2.group(1) if m2 else csrf
    return cl, csrf2


def _assert_strict_csp_and_wcag(html: str) -> None:
    assert "style=" not in html.lower(), "Inline style= attribute forbidden under strict CSP"
    assert not re.search(r"<script(?![^>]*\b(?:src|nonce)=)[^>]*>", html, re.I), "Un-nonced inline <script> forbidden under strict CSP"
    ths = re.findall(r"<th\b[^>]*>", html, re.I)
    assert ths, "Expected at least one <th> table header"
    for th in ths:
        assert 'scope="col"' in th or "scope='col'" in th, f"Missing scope='col' on {th}"
    # Strip head/comments/scripts before checking visible text for internal tracker IDs
    body = re.sub(r"<head.*?</head>", "", html, flags=re.S | re.I)
    assert not re.search(r"\b(?:B-\d{2}|E-\d{2}|RS-\d{3})\b", body), "Internal tracker ID leaked into visible HTML"


@pytest.fixture(scope="module")
def env():
    tmp = tempfile.mkdtemp(prefix="mmit-v055-test-")
    os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
    os.environ["DATA_DIR"] = tmp
    os.environ["MMIT_ANSIBLE_ENABLED"] = "1"
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        os.environ[k] = "0"

    import app.main as main_mod
    from app import agents, db, db_backend
    from app.p4 import (
        auditlog,
        auto_evidence,
        backup_verify,
        chgctl,
        enterprise_connectors,
        hostfw,
        selfbackup,
        service_restarter,
    )
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(1, 'Alpha Org')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(2, 'Beta Org')")

    pw = "CorrectHorseBattery99!"
    with db.conn() as c:
        for uname, groups, is_plat, auditor in (
            ("v055_admin", "Admin", 1, 0),
            ("v055_auditor", "Auditor", 0, 1),
            ("v055_helpdesk", "Help Desk", 0, 0),
            ("v055_org2_admin", "Server", 0, 0),
        ):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',?,0,?,1)",
                (uname, db.hashpw(pw), uname, f"{uname}@example.com", groups, is_plat, auditor),
            )
        c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(1, 'v055_auditor', 'readonly')")
        c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(1, 'v055_helpdesk', 'operator')")
        c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(2, 'v055_org2_admin', 'tenant_admin')")

    # Create assets for Org 1 and Org 2 (RFC 5737 test IPs)
    asset1_id = db.ex(
        "INSERT INTO assets(name, ip, type, os_version, org_id) VALUES(?,?,?,?,?)",
        ("srv-alpha-01", "198.51.100.10", "Linux Server", "Ubuntu 24.04", 1),
    )
    asset2_id = db.ex(
        "INSERT INTO assets(name, ip, type, os_version, org_id) VALUES(?,?,?,?,?)",
        ("srv-beta-01", "203.0.113.20", "Linux Server", "Ubuntu 24.04", 2),
    )

    # Enroll an agent on asset1_id for hostfw & service-restarter tests
    agent_key = "v055_agent_key_" + os.urandom(8).hex()
    db.ex(
        "INSERT INTO agents(asset_id, hostname, key_hash, revoked, last_seen) VALUES(?,?,?,0,?)",
        (asset1_id, "agent-alpha-01", hashlib.sha256(agent_key.encode()).hexdigest(), db.now()),
    )

    main_mod.audit({"username": "v055_admin"}, "v055 fixture event 1")
    auditlog.seal()

    # Prepare valid and corrupt backup files
    bdir = Path(selfbackup.bdir())
    valid_snap = bdir / "mmit-sched-valid.db"
    db_backend.backup_file(db.DB_PATH, str(valid_snap))
    corrupt_snap = bdir / "mmit-sched-corrupt.db"
    corrupt_snap.write_bytes(b"NOT A VALID SQLITE FILE CORRUPT PAYLOAD")

    # Prepare Ansible playbook directory & dummy playbook
    pb_root = Path(tmp) / "playbooks"
    pb_root.mkdir(parents=True, exist_ok=True)
    (pb_root / "patch_linux.yml").write_text("---\n- hosts: targets\n  tasks: []\n", encoding="utf-8")

    yield {
        "tmp": tmp,
        "app": main_mod.app,
        "client": client,
        "db": db,
        "pw": pw,
        "asset1_id": asset1_id,
        "asset2_id": asset2_id,
        "agent_key": agent_key,
        "bdir": bdir,
        "valid_snap": valid_snap,
        "corrupt_snap": corrupt_snap,
        "pb_root": pb_root,
        "auto_evidence": auto_evidence,
        "backup_verify": backup_verify,
        "chgctl": chgctl,
        "enterprise_connectors": enterprise_connectors,
        "hostfw": hostfw,
        "service_restarter": service_restarter,
    }

    try:
        db.ex("DELETE FROM backup_restore_tests WHERE backup_name IN ('mmit-sched-valid.db', 'mmit-sched-corrupt.db')")
        db.ex("DELETE FROM backup_restore_schedules")
    except Exception:
        pass
    client.__exit__(None, None, None)
    shutil.rmtree(tmp, ignore_errors=True)


# ==============================================================================
# Part 1: Scheduled CP-9 Backup Restore Verification + Failure Alerts
# ==============================================================================

def test_schedule_defaults_disabled_and_next_run_math(env):
    bv = env["backup_verify"]
    sched = bv.get_restore_schedule(1)
    assert sched["enabled"] == 0
    assert sched["cadence"] == "disabled"
    assert sched["backup_selector"] == "latest"
    assert sched["next_run_at"] == ""

    # Disabled schedule must not run when scheduler ticks
    t0 = dt.datetime(2026, 12, 20, 12, 0, 0, tzinfo=dt.timezone.utc)
    ran = bv.run_due_restore_schedules(now_dt=t0, backup_dir=str(env["bdir"]))
    assert ran == []

    # Weekly & monthly next-run calculation
    assert bv.compute_next_run("weekly", t0) == "2026-12-27T12:00:00Z"
    assert bv.compute_next_run("monthly", t0) == "2027-01-19T12:00:00Z"
    assert bv.compute_next_run("disabled", t0) == ""

    # Path traversal in selector must be rejected
    with pytest.raises(ValueError):
        bv.save_restore_schedule(1, cadence="weekly", backup_selector="../etc/passwd", actor="v055_admin")


def test_schedule_rbac_org_isolation_and_ui(env):
    adm, csrf_adm = _login_client(env["app"], "v055_admin", env["pw"])
    aud, csrf_aud = _login_client(env["app"], "v055_auditor", env["pw"])
    hd, csrf_hd = _login_client(env["app"], "v055_helpdesk", env["pw"])
    org2, csrf_org2 = _login_client(env["app"], "v055_org2_admin", env["pw"])

    # Auditor can GET /backups/restore-tests (200) but cannot POST schedule (403)
    r_aud_get = aud.get("/backups/restore-tests")
    assert r_aud_get.status_code == 200
    _assert_strict_csp_and_wcag(r_aud_get.text)
    assert "Scheduled Restore Verification" in r_aud_get.text

    r_aud_post = aud.post(
        "/backups/restore-tests/schedule",
        data={"cadence": "weekly", "backup_selector": "latest", "alert_on_failure": "1", "csrf_token": csrf_aud},
        follow_redirects=False,
    )
    assert r_aud_post.status_code == 403

    # Help Desk is forbidden from both GET and POST
    assert hd.get("/backups/restore-tests").status_code == 403
    assert hd.post(
        "/backups/restore-tests/schedule",
        data={"cadence": "weekly", "backup_selector": "latest", "alert_on_failure": "1", "csrf_token": csrf_hd},
        follow_redirects=False,
    ).status_code == 403

    # Platform admin configures Org 1 schedule via UI POST
    r_adm = adm.post(
        "/backups/restore-tests/schedule",
        data={"cadence": "weekly", "backup_selector": "mmit-sched-valid.db", "alert_on_failure": "1", "csrf_token": csrf_adm},
        follow_redirects=False,
    )
    assert r_adm.status_code == 303
    assert env["backup_verify"].get_restore_schedule(1)["cadence"] == "weekly"

    # Org 2 stays disabled (org isolation) until org2 admin sets monthly
    assert env["backup_verify"].get_restore_schedule(2)["cadence"] == "disabled"
    r_org2 = org2.post(
        "/backups/restore-tests/schedule",
        data={"cadence": "monthly", "backup_selector": "mmit-sched-corrupt.db", "alert_on_failure": "1", "csrf_token": csrf_org2},
        follow_redirects=False,
    )
    assert r_org2.status_code == 303
    assert env["backup_verify"].get_restore_schedule(2)["cadence"] == "monthly"
    assert env["backup_verify"].get_restore_schedule(1)["cadence"] == "weekly"

    # Admin GET shows strict-CSP schedule form
    r_adm_get = adm.get("/backups/restore-tests")
    assert r_adm_get.status_code == 200
    _assert_strict_csp_and_wcag(r_adm_get.text)


def test_due_schedule_runner_pass_and_fail_alert_without_secrets(env):
    bv = env["backup_verify"]
    db = env["db"]

    t_set = dt.datetime(2026, 12, 1, 10, 0, 0, tzinfo=dt.timezone.utc)
    bv.save_restore_schedule(1, cadence="weekly", backup_selector="mmit-sched-valid.db", alert_on_failure=True, actor="v055_admin", now_dt=t_set)
    bv.save_restore_schedule(2, cadence="monthly", backup_selector="mmit-sched-corrupt.db", alert_on_failure=True, actor="v055_org2_admin", now_dt=t_set)

    # Before due time: nothing runs
    early = dt.datetime(2026, 12, 5, 10, 0, 0, tzinfo=dt.timezone.utc)
    assert bv.run_due_restore_schedules(now_dt=early, backup_dir=str(env["bdir"])) == []

    # At +8 days: Org 1 weekly is due and passes; Org 2 monthly not yet due
    t_week = dt.datetime(2026, 12, 9, 10, 0, 0, tzinfo=dt.timezone.utc)
    res_week = bv.run_due_restore_schedules(now_dt=t_week, backup_dir=str(env["bdir"]))
    assert len(res_week) == 1
    assert res_week[0]["org_id"] == 1
    assert res_week[0]["status"] == "pass"
    assert res_week[0]["alerted"] is False
    assert res_week[0]["evidence_artifact_id"]

    s1 = bv.get_restore_schedule(1)
    assert s1["last_status"] == "pass"
    assert s1["last_run_id"] == res_week[0]["run_id"]
    assert s1["next_run_at"] == "2026-12-16T10:00:00Z"

    # Verify CP-9 evidence artifact exists and is indexed in auto_evidence_events
    ev_cp9 = db.q(
        "SELECT * FROM auto_evidence_events WHERE org_id=1 AND event_type='backup_restore_verify' AND source_id=?",
        (f"restore-test:{res_week[0]['run_id']}",),
        one=True,
    )
    assert ev_cp9 is not None
    assert "CP-9" in ev_cp9["controls_json"]

    # At +35 days: Org 2 monthly corrupt backup is due -> fails and emits alert with zero secrets
    secret_pw = "UltraSecretPassphrase_999!"
    t_month = dt.datetime(2027, 1, 5, 10, 0, 0, tzinfo=dt.timezone.utc)
    res_month = bv.run_due_restore_schedules(now_dt=t_month, backup_dir=str(env["bdir"]), passphrase=secret_pw)
    org2_res = [r for r in res_month if r["org_id"] == 2]
    assert len(org2_res) == 1
    assert org2_res[0]["status"] == "fail"
    assert org2_res[0]["alerted"] is True

    alert_row = db.q(
        "SELECT * FROM alerts WHERE org_id=2 AND kind='BACKUP_RESTORE_TEST_FAILED' ORDER BY id DESC LIMIT 1",
        one=True,
    )
    assert alert_row is not None
    assert alert_row["severity"] == "critical"
    assert "mmit-sched-corrupt.db" in alert_row["message"]
    assert secret_pw not in alert_row["message"]

    # Disable schedules so subsequent tests have a clean slate
    bv.save_restore_schedule(1, cadence="disabled", actor="v055_admin")
    bv.save_restore_schedule(2, cadence="disabled", actor="v055_org2_admin")


# ==============================================================================
# Part 2: Automatic SHA-256 Compliance Evidence Pipeline (CM-3 / SI-2)
# ==============================================================================

def test_auto_evidence_all_four_operational_hooks(env):
    db = env["db"]
    client = env["client"]

    # 1. Approved Change completion -> CM-3
    cid = db.ex(
        "INSERT INTO changes(title, description, change_type, risk, status, org_id, created) VALUES(?,?,?,?,?,?,?)",
        ("Patch web tier TLS config", "Update ciphers", "Normal", "Low", "Approved", 1, db.now()),
    )
    chg_row = db.q("SELECT * FROM changes WHERE id=?", (cid,), one=True)
    db.ex("UPDATE changes SET status='Completed' WHERE id=?", (cid,))
    env["chgctl"].after_transition(chg_row, "Completed", "v055_admin", close_code="Successful", close_notes="Verified")

    ev_chg = db.q(
        "SELECT * FROM auto_evidence_events WHERE org_id=1 AND event_type='change_completed' AND source_id=?",
        (f"change:{cid}",),
        one=True,
    )
    assert ev_chg is not None
    assert "CM-3" in json.loads(ev_chg["controls_json"])
    assert len(ev_chg["sha256"]) == 64
    assert ev_chg["evidence_artifact_id"]
    link_chg = db.q(
        "SELECT * FROM evidence_vault_links WHERE org_id=1 AND artifact_id=? AND control_id='CM-3'",
        (ev_chg["evidence_artifact_id"],),
        one=True,
    )
    assert link_chg is not None

    # 2. B-91 Host-Firewall push completion -> CM-3
    aid = env["asset1_id"]
    env["hostfw"]._ensure_host(aid, 1)
    db.ex("UPDATE host_fw_hosts SET mode='managed', backend='ufw' WHERE asset_id=?", (aid,))
    rid = db.ex(
        "INSERT INTO host_fw_rules(asset_id, org_id, direction, action, protocol, port, remote_cidr, description, status, requested_by, approved_by, created_ts, updated_ts) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (aid, 1, "inbound", "allow", "tcp", "443", "198.51.100.0/24", "HTTPS allow", "approved", "v055_admin", "v055_admin", db.now(), db.now()),
    )
    # Compute expected hash from desired bundle
    r_des = client.get("/api/agent/hostfw/desired", headers={"X-Agent-Token": env["agent_key"]})
    assert r_des.status_code == 200, r_des.text
    rhash = r_des.json()["ruleset_hash"]

    r_hfw = client.post(
        "/api/agent/hostfw/report",
        headers={"X-Agent-Token": env["agent_key"]},
        json={"backend": "ufw", "status": "applied", "ruleset_hash": rhash, "rule_ids": [rid], "output": "Rules applied cleanly"},
    )
    assert r_hfw.status_code == 200, r_hfw.text
    sync_id = r_hfw.json()["sync_id"]
    ev_hfw = db.q(
        "SELECT * FROM auto_evidence_events WHERE org_id=1 AND event_type='host_fw_push' AND source_id=?",
        (f"hostfw-sync:{sync_id}",),
        one=True,
    )
    assert ev_hfw is not None
    assert "CM-3" in json.loads(ev_hfw["controls_json"])
    assert ev_hfw["evidence_artifact_id"]

    # 3. B-94 Service restart completion -> CM-3, SI-2
    sjob_id = db.ex(
        "INSERT INTO service_restart_jobs(asset_id, org_id, service_name, reason, ticket_ref, status, requested_by, approved_by, requested_ts, approved_ts) "
        "VALUES(?,?,?,?,?,?,?,?,?,?)",
        (aid, 1, "nginx", "Reload TLS config", "INC-1001", "dispatched", "v055_admin", "v055_admin", db.now(), db.now()),
    )
    r_sr = client.post(
        "/api/agent/service-restart/report",
        headers={"X-Agent-Token": env["agent_key"]},
        json={"job_id": sjob_id, "exit_code": 0, "pre_state": "active", "post_state": "active", "output": "restarted ok"},
    )
    assert r_sr.status_code == 200, r_sr.text
    ev_sr = db.q(
        "SELECT * FROM auto_evidence_events WHERE org_id=1 AND event_type='service_restart' AND source_id=?",
        (f"service-restart:{sjob_id}",),
        one=True,
    )
    assert ev_sr is not None
    assert set(json.loads(ev_sr["controls_json"])) == {"CM-3", "SI-2"}
    links_sr = db.q(
        "SELECT control_id FROM evidence_vault_links WHERE org_id=1 AND artifact_id=?",
        (ev_sr["evidence_artifact_id"],),
    )
    assert {"CM-3", "SI-2"} <= {r["control_id"] for r in links_sr}

    # 4. Ansible runner completion -> CM-3, SI-2 (with secret redaction)
    ec = env["enterprise_connectors"]
    ec.save_ansible_config(1, enabled=True, playbook_root=str(env["pb_root"]), actor="v055_admin")

    def _fake_exec(argv, **kwargs):
        return SimpleNamespace(returncode=0, stdout="PLAY RECAP ok=1 changed=1", stderr="")

    ans_res = ec.run_ansible_playbook(
        1,
        playbook="patch_linux.yml",
        asset_ids=[aid],
        check_mode=False,
        extra_vars={"patch_group": "web", "ansible_password": "SuperSecretAnsiblePw!"},
        actor="v055_admin",
        executor=_fake_exec,
        ansible_bin_path="/bin/true",
    )
    ev_ans = db.q(
        "SELECT * FROM auto_evidence_events WHERE org_id=1 AND event_type='ansible_run' AND source_id=?",
        (f"ansible-run:{ans_res['id']}",),
        one=True,
    )
    assert ev_ans is not None
    assert set(json.loads(ev_ans["controls_json"])) == {"CM-3", "SI-2"}
    art_ans = db.q("SELECT * FROM evidence_vault_artifacts WHERE id=?", (ev_ans["evidence_artifact_id"],), one=True)
    assert art_ans is not None
    assert "SuperSecretAnsiblePw!" not in (art_ans.get("extracted_text") or "")
    assert "SuperSecretAnsiblePw!" not in (ev_ans.get("summary") or "")


def test_idempotency_secret_redaction_and_org_isolation(env):
    ae = env["auto_evidence"]
    db = env["db"]

    first = ae.emit_operational_evidence(
        None,
        org_id=1,
        event_type="change_completed",
        source_id="idemp-test-01",
        title="=FormulaTitle Change",
        summary="token=TopSecretInlineToken123 completed cleanly",
        actor="v055_admin",
        controls=("CM-3", "SI-2"),
        payload={
            "api_key": "MyRawApiKey999",
            "nested": {"password": "MyRawPassword888", "safe": "ok"},
            "note": "Authorization: Bearer VerySecretBearer777",
        },
    )
    assert first["deduplicated"] is False
    assert "TopSecretInlineToken123" not in first["summary"]

    # Check stored artifact bytes on disk contain [REDACTED] and zero raw secrets
    art = db.q("SELECT * FROM evidence_vault_artifacts WHERE id=?", (first["evidence_artifact_id"],), one=True)
    assert art is not None
    assert art["sha256"] == first["sha256"]
    raw_text = art.get("extracted_text") or ""
    for secret in ("MyRawApiKey999", "MyRawPassword888", "VerySecretBearer777", "TopSecretInlineToken123"):
        assert secret not in raw_text

    # Duplicate emit must be strictly idempotent
    before_events = db.q("SELECT COUNT(*) AS n FROM auto_evidence_events WHERE org_id=1", one=True)["n"]
    before_arts = db.q("SELECT COUNT(*) AS n FROM evidence_vault_artifacts WHERE org_id=1", one=True)["n"]
    second = ae.emit_operational_evidence(
        None,
        org_id=1,
        event_type="change_completed",
        source_id="idemp-test-01",
        title="Different title ignored",
        summary="Ignored",
        actor="v055_admin",
        controls=("CM-3",),
        payload={"safe": "ignored"},
    )
    assert second["deduplicated"] is True
    assert second["id"] == first["id"]
    assert second["sha256"] == first["sha256"]
    assert db.q("SELECT COUNT(*) AS n FROM auto_evidence_events WHERE org_id=1", one=True)["n"] == before_events
    assert db.q("SELECT COUNT(*) AS n FROM evidence_vault_artifacts WHERE org_id=1", one=True)["n"] == before_arts

    # Emit an Org 2 event and verify strict org isolation
    ae.emit_operational_evidence(
        None,
        org_id=2,
        event_type="host_fw_push",
        source_id="org2-only-fw-99",
        title="Org2 Isolated FW Push",
        summary="Beta org only",
        actor="v055_org2_admin",
        controls=("CM-3",),
        payload={"asset_id": env["asset2_id"]},
    )
    org1_rows, _ = ae.list_auto_evidence(1)
    org2_rows, _ = ae.list_auto_evidence(2)
    assert all(r["org_id"] == 1 for r in org1_rows)
    assert all(r["source_id"] != "org2-only-fw-99" for r in org1_rows)
    assert any(r["source_id"] == "org2-only-fw-99" for r in org2_rows)


def test_auto_evidence_ui_csp_wcag_and_formula_safe_exports(env):
    adm, _ = _login_client(env["app"], "v055_admin", env["pw"])
    hd, _ = _login_client(env["app"], "v055_helpdesk", env["pw"])

    assert hd.get("/compliance/auto-evidence").status_code == 403

    r = adm.get("/compliance/auto-evidence")
    assert r.status_code == 200
    _assert_strict_csp_and_wcag(r.text)
    assert "Automated Compliance Evidence Pipeline" in r.text
    assert "CM-3" in r.text and "SI-2" in r.text and "CP-9" in r.text

    # Formula-safe CSV export
    r_csv = adm.get("/compliance/auto-evidence/export.csv")
    assert r_csv.status_code == 200
    assert "text/csv" in r_csv.headers["content-type"]
    rows = list(csv.reader(io.StringIO(r_csv.text)))
    assert rows[0][0] == "Event ID"
    titles = [row[5] for row in rows[1:]]
    assert any(t.startswith("'=FormulaTitle") for t in titles), f"Formula injection not neutralized: {titles}"

    # JSON export
    r_json = adm.get("/compliance/auto-evidence/export.json")
    assert r_json.status_code == 200
    doc = r_json.json()
    assert doc["schema"] == "mmit.auto_evidence.export.v1"
    assert doc["count"] == len(doc["items"])
    assert doc["summary"]["by_control"]["CM-3"] >= 4


def test_auto_evidence_api_v1_contract_and_filtering(env):
    client = env["client"]
    db = env["db"]

    tok_ok = _make_token(client, db, "v055_read", 1, "compliance:read")
    tok_bad_scope = _make_token(client, db, "v055_noscope", 1, "assets:read")

    # Unauthenticated -> 401
    r0 = client.get("/api/v1/compliance/auto-evidence")
    assert r0.status_code == 401

    # Missing scope -> 403 ErrorEnvelope
    r_sc = client.get("/api/v1/compliance/auto-evidence", headers={"Authorization": f"Bearer {tok_bad_scope}"})
    assert r_sc.status_code == 403
    assert "error" in r_sc.json()

    # Cross-org request -> 403 ErrorEnvelope
    r_xo = client.get("/api/v1/compliance/auto-evidence?org_id=2", headers={"Authorization": f"Bearer {tok_ok}"})
    assert r_xo.status_code == 403
    assert "error" in r_xo.json()

    # Invalid event_type -> 400 ErrorEnvelope
    r_bad = client.get("/api/v1/compliance/auto-evidence?event_type=invalid_ev", headers={"Authorization": f"Bearer {tok_ok}"})
    assert r_bad.status_code == 400
    assert r_bad.json()["error"]["code"] == "invalid_parameter"

    # Valid call -> 200, X-API-Version: 1, X-Request-Id, pagination & summary
    r = client.get("/api/v1/compliance/auto-evidence?limit=2", headers={"Authorization": f"Bearer {tok_ok}"})
    assert r.status_code == 200, r.text
    assert r.headers.get("X-API-Version") == "1"
    assert r.headers.get("X-Request-Id")
    body = r.json()
    assert len(body["items"]) <= 2
    assert body["total"] >= 4
    assert body["summary"]["org_id"] == 1
    assert body["summary"]["by_control"]["CM-3"] >= 4
    assert body["summary"]["by_control"]["SI-2"] >= 2

    # Filtering by event_type & control
    r_f = client.get(
        "/api/v1/compliance/auto-evidence?event_type=service_restart&control=SI-2",
        headers={"Authorization": f"Bearer {tok_ok}"},
    )
    assert r_f.status_code == 200
    items = r_f.json()["items"]
    assert len(items) >= 1
    assert all(it["event_type"] == "service_restart" and "SI-2" in it["controls"] for it in items)

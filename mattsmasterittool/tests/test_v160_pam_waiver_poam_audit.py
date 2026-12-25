import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def isolated_env(monkeypatch):
    td = tempfile.mkdtemp(prefix="mmit_v160_pam_")
    db_path = os.path.join(td, "itops.db")
    monkeypatch.setenv("ITOPS_DB", db_path)
    monkeypatch.setenv("DATA_DIR", td)
    monkeypatch.setenv("ITOPS_POLLER", "0")
    monkeypatch.setenv("ITOPS_SCANNER", "0")
    monkeypatch.setenv("ITOPS_RUNNER", "0")
    monkeypatch.setenv("ITOPS_P4", "0")

    import app.db as db_mod
    from app.p4 import cloud_posture, pam, poam, risk_waivers, sbom

    monkeypatch.setattr(db_mod, "DB_PATH", db_path)
    monkeypatch.setattr(db_mod, "DATA_DIR", td)
    db_mod.init()
    with sqlite3.connect(db_path) as con:
        con.executescript(pam.SCHEMA)
        con.executescript(risk_waivers.SCHEMA)
        con.executescript(poam.SCHEMA)
        con.executescript(cloud_posture.SCHEMA)
        con.commit()
    try:
        yield db_path, sbom
    finally:
        shutil.rmtree(td, ignore_errors=True)


def test_pam_waiver_poam_empty_clean(isolated_env):
    _db_path, sbom = isolated_env
    res = sbom.audit_pam_waiver_poam()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0
    md = sbom._pam_waiver_poam_markdown(res)
    assert "PAM Checkout, Risk Waiver Expiry & POA&M" in md
    assert "CLEAN" in md


def test_pam_waiver_poam_compliant_governance(isolated_env):
    db_path, sbom = isolated_env
    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    future_iso = (now + timedelta(days=60)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    future_date = (now + timedelta(days=60)).strftime("%Y-%m-%d")
    with sqlite3.connect(db_path) as con:
        con.execute(
            "INSERT INTO pam_checkouts(id, cred_id, who, reason, ticket_id, out_ts, due_ts, status) VALUES (1, 10, 'alice', 'CHG-101', 101, ?, ?, 'Active')",
            (now_iso, future_iso),
        )
        con.execute(
            "INSERT INTO pam_history(id, cred_id, ts, who, secret_enc, reason) VALUES (1, 10, ?, 'system', 'enc', 'scheduled')",
            (now_iso,),
        )
        con.execute(
            """INSERT INTO risk_waivers(id, org_id, waiver_code, title, policy_or_control_ref, risk_severity, compensating_controls, expires_at, status, requested_at, decided_by, updated_at)
               VALUES (1, 1, 'RW-001', 'Legacy TLS Bridge', 'SC-8', 'high', 'Isolated VLAN + IPS', ?, 'approved', ?, 'ciso', ?)""",
            (future_date, now_iso, now_iso),
        )
        con.execute(
            "INSERT INTO poam_items(id, plan_id, org_id, item_key, weakness, security_control, poc, scheduled_completion, risk_level, status) VALUES (1, 1, 1, 'POAM-01', 'MFA rollout', 'IA-2', 'bob', ?, 'high', 'Ongoing')",
            (future_date,),
        )
        con.execute(
            """INSERT INTO cloud_inv_posture_findings(id, org_id, run_id, provider, account_or_project, resource_id, resource_type, rule_id, domain, severity, status, summary, evaluated_at)
               VALUES (1, 1, 1, 'aws', 'acct-01', 's3-logs', 's3', 'S3-ENC', 'storage', 'high', 'pass', 'Encrypted', ?)""",
            (now_iso,),
        )
        con.commit()

    res = sbom.audit_pam_waiver_poam()
    assert res["summary"]["score"] == 100
    assert res["summary"]["grade"] == "A"
    assert res["summary"]["findings_total"] == 0


def test_pam_waiver_poam_detects_all_violations(isolated_env):
    db_path, sbom = isolated_env
    now = datetime.now(timezone.utc)
    now_iso = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    past_iso = (now - timedelta(hours=12)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    old_rot_iso = (now - timedelta(days=140)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    past_date = (now - timedelta(days=10)).strftime("%Y-%m-%d")
    soon_date = (now + timedelta(days=5)).strftime("%Y-%m-%d")

    with sqlite3.connect(db_path) as con:
        con.execute(
            "INSERT INTO pam_checkouts(id, cred_id, who, reason, ticket_id, out_ts, due_ts, status) VALUES (1, 11, 'eve', '', NULL, ?, ?, 'Active')",
            (old_rot_iso, past_iso),
        )
        con.execute(
            "INSERT INTO pam_history(id, cred_id, ts, who, secret_enc, reason) VALUES (1, 11, ?, 'system', 'enc', 'initial')",
            (old_rot_iso,),
        )
        con.execute(
            """INSERT INTO risk_waivers(id, org_id, waiver_code, title, policy_or_control_ref, risk_severity, compensating_controls, expires_at, status, requested_at, decided_by, updated_at)
               VALUES (1, 1, 'RW-EXP', 'Expired Exception', 'AC-2', 'critical', '', ?, 'approved', ?, '', ?)""",
            (past_date, now_iso, now_iso),
        )
        con.execute(
            """INSERT INTO risk_waivers(id, org_id, waiver_code, title, policy_or_control_ref, risk_severity, compensating_controls, expires_at, status, requested_at, decided_by, updated_at)
               VALUES (2, 1, 'RW-SOON', 'Expiring Exception', 'CM-6', 'medium', 'Monitored', ?, 'approved', ?, 'isso', ?)""",
            (soon_date, now_iso, now_iso),
        )
        con.execute(
            "INSERT INTO poam_items(id, plan_id, org_id, item_key, weakness, security_control, poc, scheduled_completion, risk_level, status) VALUES (1, 1, 1, 'POAM-LATE', 'Overdue fix', 'SI-2', 'ops', ?, 'high', 'Ongoing')",
            (past_date,),
        )
        con.execute(
            "INSERT INTO poam_items(id, plan_id, org_id, item_key, weakness, security_control, poc, scheduled_completion, risk_level, status) VALUES (2, 1, 1, 'POAM-NODATE', 'Unscheduled fix', 'CM-7', 'ops', '', 'moderate', 'Ongoing')",
        )
        con.execute(
            """INSERT INTO cloud_inv_posture_findings(id, org_id, run_id, provider, account_or_project, resource_id, resource_type, rule_id, domain, severity, status, summary, evaluated_at)
               VALUES (1, 1, 1, 'aws', 'acct-01', 'sg-public', 'sg', 'SG-OPEN', 'network', 'critical', 'fail', 'Public admin port open', ?)""",
            (now_iso,),
        )
        con.commit()

    res = sbom.audit_pam_waiver_poam(waiver_warning_days=14, max_pam_rotation_days=90)
    codes = {f["code"] for f in res["findings"]}
    expected = {
        "PAM_CHECKOUT_OVERDUE",
        "PAM_CHECKOUT_UNTRACKED",
        "PAM_ROTATION_OVERDUE",
        "RISK_WAIVER_EXPIRED",
        "RISK_WAIVER_EXPIRING_SOON",
        "RISK_WAIVER_INCOMPLETE_GOVERNANCE",
        "POAM_ITEM_OVERDUE",
        "POAM_MISSING_DUE_DATE",
        "CLOUD_POSTURE_OPEN_CRITICAL_HIGH",
    }
    assert expected.issubset(codes), f"Missing codes: {expected - codes}"
    assert res["summary"]["score"] < 30


def test_pam_waiver_poam_http_endpoint(isolated_env, monkeypatch):
    _db_path, sbom = isolated_env
    from fastapi import FastAPI

    app = FastAPI()
    app.include_router(sbom.router)
    monkeypatch.setattr(sbom, "user", lambda req: {"id": 1, "username": "auditor", "is_admin": True})
    monkeypatch.setattr(sbom, "require", lambda u, *g: u)
    client = TestClient(app)

    r_json = client.get("/api/v1/sbom/pam-waiver-poam-audit")
    assert r_json.status_code == 200
    assert r_json.json()["summary"]["score"] == 100

    r_md = client.get("/api/v1/sbom/pam-waiver-poam-audit?format=md")
    assert r_md.status_code == 200
    assert "text/markdown" in r_md.headers["content-type"]
    assert "# PAM Checkout, Risk Waiver Expiry & POA&M" in r_md.text

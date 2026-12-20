"""Comprehensive test suite for FedRAMP / NIST SP 800-53 CA-7 ConMon Readiness (0.55.0-beta.1)."""
from __future__ import annotations

import atexit
import csv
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
            (org_id, name, cid, db.hashpw(sec), scopes, "conmon-test", db.now()),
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


def _assert_strict_csp_and_wcag(html: str) -> None:
    assert "style=" not in html.lower(), "Inline style= attribute forbidden under strict CSP"
    assert not re.search(r"<script(?![^>]*\b(?:src|nonce)=)[^>]*>", html, re.I), "Un-nonced inline <script> forbidden"
    ths = re.findall(r"<th\b[^>]*>", html, re.I)
    assert ths, "Expected at least one <th> table header"
    for th in ths:
        assert 'scope="col"' in th or "scope='col'" in th, f"Missing scope='col' on {th}"
    body = re.sub(r"<head.*?</head>", "", html, flags=re.S | re.I)
    assert not re.search(r"\b(?:B-\d{2}|E-\d{2}|RS-\d{3})\b", body), "Internal tracker ID leaked into visible HTML"


@pytest.fixture(scope="module")
def env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit-v055-conmon-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import conmon
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    org_a = 71
    org_b = 72
    now_dt = datetime.now(timezone.utc)
    d_past_20 = (now_dt - timedelta(days=20)).strftime("%Y-%m-%d")
    d_past_45 = (now_dt - timedelta(days=45)).strftime("%Y-%m-%dT12:00:00Z")
    d_past_5 = (now_dt - timedelta(days=5)).strftime("%Y-%m-%dT12:00:00Z")
    d_future_30 = (now_dt + timedelta(days=30)).strftime("%Y-%m-%d")
    d_expired_3 = (now_dt - timedelta(days=3)).strftime("%Y-%m-%d")
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    pw = "ConMonStrongPass99!"
    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, ?)", (org_a, "ConMon Alpha Org"))
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(?, ?)", (org_b, "ConMon Beta Clean Org"))

        for uname, groups, is_plat, auditor, org_map in (
            ("conmon_admin", "Admin", 1, 0, (org_a, org_b)),
            ("conmon_isso", "ISSO", 0, 0, (org_a,)),
            ("conmon_auditor", "Auditor", 0, 1, (org_a,)),
            ("conmon_helpdesk", "Help Desk", 0, 0, (org_a,)),
            ("conmon_orgb", "ISSO", 0, 0, (org_b,)),
        ):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',?,0,?,1)",
                (uname, db.hashpw(pw), uname, f"{uname}@example.test", groups, is_plat, auditor),
            )
            c.execute("DELETE FROM org_members WHERE username=?", (uname,))
            for oid in org_map:
                c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(?, ?, ?)", (oid, uname, "tenant_admin"))

        # ---- Seed Org A (non-compliant across all 4 pillars) ----
        c.execute(
            "INSERT INTO poam_plans(org_id, system_name, created, updated, created_by) VALUES(?,?,?,?,?)",
            (org_a, "Alpha Boundary", now_iso, now_iso, "conmon_isso"),
        )
        plan_a = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        # Overdue High POA&M (with formula injection payload to verify CSV escaping!)
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, scheduled_completion, risk_level, status, created, updated, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (plan_a, org_a, "POAM-A1", "=CMD|'/C calc'!A0 unpatched gateway", "CA-5", d_past_20, "High", "Ongoing", now_iso, now_iso, "conmon_isso"),
        )
        # Future-due open POA&M (should count in open_total, NOT overdue_total)
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, scheduled_completion, risk_level, status, created, updated, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (plan_a, org_a, "POAM-A2", "Scheduled quarterly review", "CA-7", d_future_30, "Moderate", "Ongoing", now_iso, now_iso, "conmon_isso"),
        )
        # Completed POA&M (past due date, must NOT count)
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, scheduled_completion, risk_level, status, created, updated, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (plan_a, org_a, "POAM-A3", "Already closed item", "CA-5", d_past_20, "High", "Completed", now_iso, now_iso, "conmon_isso"),
        )

        # Stale Evidence Vault artifact (45d old -> stale at 30d, NOT stale at 90d)
        c.execute(
            "INSERT INTO evidence_vault_artifacts(org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, control_id, uploaded_by, uploaded_ts, verified_ok) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_a, "Quarterly Firewall Review", "fw-review.pdf", "application/pdf", "pdf", 1024, "a" * 64, "org71/fw-review.pdf", "CA-7", "conmon_isso", d_past_45, 1),
        )
        # Fresh Evidence Vault artifact (5d old -> NOT stale)
        c.execute(
            "INSERT INTO evidence_vault_artifacts(org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, control_id, uploaded_by, uploaded_ts, verified_ok) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_a, "Current Audit Log Seal", "audit-seal.txt", "text/plain", "txt", 512, "b" * 64, "org71/audit-seal.txt", "AU-11", "conmon_isso", d_past_5, 1),
        )
        # Expired Class-C capture
        c.execute(
            "INSERT INTO class_c_captures(org_id, framework_key, control_id, title, owner, cadence_days, due_soon_days, next_due_ts, created_by, created_ts, updated_ts) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (org_a, "nist-800-53", "AU-11", "Offsite Media Retention Attestation", "conmon_isso", 90, 14, d_expired_3, "conmon_isso", now_iso, now_iso),
        )

        # Failed CP-9 backup restore test + enabled schedule
        c.execute(
            "INSERT OR REPLACE INTO backup_restore_schedules(org_id, enabled, cadence, backup_selector, alert_on_failure, last_run_at, last_status, updated_by, updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (org_a, 1, "weekly", "latest", 1, now_iso, "fail", "conmon_isso", now_iso),
        )
        c.execute(
            "INSERT INTO backup_restore_tests(org_id, backup_name, backup_sha256, backup_format, status, integrity_ok, parity_status, audit_chain_status, actor, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (org_a, "nightly-alpha.mmitbk", "c" * 64, "mmitbk", "fail", 0, "fail", "broken", "scheduler", now_iso),
        )

        # Open Critical + High cloud posture findings
        c.execute(
            "INSERT INTO cloud_inv_posture_findings(org_id, run_id, provider, account_or_project, region, resource_id, resource_type, rule_id, domain, severity, status, nist_controls, summary, evidence_hash, evaluated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_a, 1, "aws", "198.51.100.10-acct", "us-east-1", "bucket-public-alpha", "s3_bucket", "CLD-PUB-001", "public_exposure", "critical", "fail", "SC-7,AC-3", "Public S3 bucket exposed", "d" * 64, now_iso),
        )
        c.execute(
            "INSERT INTO cloud_inv_posture_findings(org_id, run_id, provider, account_or_project, region, resource_id, resource_type, rule_id, domain, severity, status, nist_controls, summary, evidence_hash, evaluated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_a, 1, "azure", "sub-alpha", "eastus", "sa-unenc-alpha", "storage_account", "CLD-ENC-001", "encryption_at_rest", "high", "fail", "SC-28", "=CMD|'/C calc'!A0", "e" * 64, now_iso),
        )
        # Asset + Open High finding + Closed Critical finding in findings table
        c.execute(
            "INSERT INTO assets(name, ip, type, org_id) VALUES(?,?,?,?)",
            ("alpha-srv-01", "198.51.100.25", "server", org_a),
        )
        asset_a = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO findings(asset_id, source, ref, title, severity, status, cve, ts) VALUES(?,?,?,?,?,?,?,?)",
            (asset_a, "openscap", "CCE-80001", "SSH root login enabled", "High", "open", "", now_iso),
        )
        c.execute(
            "INSERT INTO findings(asset_id, source, ref, title, severity, status, cve, ts) VALUES(?,?,?,?,?,?,?,?)",
            (asset_a, "openscap", "CCE-80002", "Resolved critical finding", "Critical", "fixed", "CVE-2026-0001", now_iso),
        )

        # ---- Seed Org B (completely clean -> ready / 100) ----
        c.execute(
            "INSERT INTO backup_restore_tests(org_id, backup_name, backup_sha256, backup_format, status, integrity_ok, parity_status, audit_chain_status, actor, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (org_b, "nightly-beta.mmitbk", "f" * 64, "mmitbk", "pass", 1, "pass", "ok", "scheduler", now_iso),
        )
        c.execute(
            "INSERT INTO evidence_vault_artifacts(org_id, title, filename, media_type, file_kind, size_bytes, sha256, rel_path, control_id, uploaded_by, uploaded_ts, verified_ok) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_b, "Fresh Beta Evidence", "beta.txt", "text/plain", "txt", 128, "1" * 64, "org72/beta.txt", "CA-7", "conmon_orgb", d_past_5, 1),
        )

    tok_a = _make_token(client, db, "conmon_read_a", org_a, "compliance:read")
    tok_b = _make_token(client, db, "conmon_read_b", org_b, "compliance:read")
    tok_wrong_scope = _make_token(client, db, "conmon_wrong", org_a, "assets:read")

    yield SimpleNamespace(
        app=main_mod.app,
        client=client,
        db=db,
        conmon=conmon,
        org_a=org_a,
        org_b=org_b,
        pw=pw,
        tok_a=tok_a,
        tok_b=tok_b,
        tok_wrong_scope=tok_wrong_scope,
    )
    client.__exit__(None, None, None)


def test_rollup_determinism_and_scoring(env):
    with env.db.conn() as c:
        r1 = env.conmon.build_conmon_readiness(c, env.org_a, stale_days=30, as_of="2026-12-20T18:00:00Z")
        r2 = env.conmon.build_conmon_readiness(c, env.org_a, stale_days=30, as_of="2026-12-20T18:00:00Z")
        rb = env.conmon.build_conmon_readiness(c, env.org_b, stale_days=30, as_of="2026-12-20T18:00:00Z")

    assert r1 == r2, "ConMon rollup must be strictly deterministic"
    p = r1["summary"]["pillars"]
    assert p["poam"]["open_total"] == 2
    assert p["poam"]["overdue_total"] == 1
    assert p["evidence"]["total_artifacts"] == 2
    assert p["evidence"]["stale_count"] == 1
    assert p["evidence"]["expiring_or_expired_count"] == 1
    assert p["backup_restore"]["schedule_enabled"] is True
    assert p["backup_restore"]["failed_recent_runs"] == 1
    assert p["backup_restore"]["latest_status"] == "fail"
    assert p["findings"]["open_critical"] == 1
    assert p["findings"]["open_high"] == 2
    assert p["findings"]["open_total"] == 3

    # Deductions: poam=10, evidence=8+4=12, backup_restore=20, findings=8+4+4=16 -> total 58 -> score 42 -> not_ready
    assert r1["readiness_score"] == 42
    assert r1["readiness_status"] == "not_ready"
    assert len(r1["items"]) == 7

    # Clean Org B must be strictly isolated and score 100 / ready
    assert rb["readiness_score"] == 100
    assert rb["readiness_status"] == "ready"
    assert rb["items"] == []
    assert rb["summary"]["pillars"]["backup_restore"]["latest_status"] == "pass"


def test_stale_days_tuning_and_filtering(env):
    r_30 = env.conmon.get_conmon_readiness(env.org_a, stale_days=30)
    r_90 = env.conmon.get_conmon_readiness(env.org_a, stale_days=90)
    assert r_30["summary"]["pillars"]["evidence"]["stale_count"] == 1
    assert r_90["summary"]["pillars"]["evidence"]["stale_count"] == 0
    assert r_90["readiness_score"] > r_30["readiness_score"]

    only_poam = env.conmon.get_conmon_readiness(env.org_a, pillar="poam")
    assert len(only_poam["items"]) == 1
    assert all(it["pillar"] == "poam" for it in only_poam["items"])

    only_crit = env.conmon.get_conmon_readiness(env.org_a, severity="critical")
    assert len(only_crit["items"]) == 2
    assert all(it["severity"] == "critical" for it in only_crit["items"])

    q_hit = env.conmon.get_conmon_readiness(env.org_a, q_text="bucket-public-alpha")
    assert len(q_hit["items"]) == 1
    assert q_hit["items"][0]["pillar"] == "findings"


def test_rbac_ui_and_strict_csp_wcag(env):
    for uname in ("conmon_isso", "conmon_auditor"):
        cl = _login_client(env.app, uname, env.pw)
        r = cl.get("/compliance/conmon")
        assert r.status_code == 200, f"{uname} should access /compliance/conmon"
        _assert_strict_csp_and_wcag(r.text)
        assert "Continuous Monitoring Readiness" in r.text
        assert "POAM-A1" in r.text
        assert "bucket-public-alpha" in r.text

    # Unauthorized role gets 403 on UI and export routes
    cl_hd = _login_client(env.app, "conmon_helpdesk", env.pw)
    for path in (
        "/compliance/conmon",
        "/compliance/conmon/export.csv",
        "/compliance/conmon/export.json",
        "/compliance/conmon/export.pdf",
    ):
        resp = cl_hd.get(path)
        assert resp.status_code == 403, f"Help Desk must get 403 on {path}, got {resp.status_code}"

    # Org B user sees clean org B only (strict org isolation)
    cl_b = _login_client(env.app, "conmon_orgb", env.pw)
    rb = cl_b.get("/compliance/conmon")
    assert rb.status_code == 200
    assert "POAM-A1" not in rb.text
    assert "bucket-public-alpha" not in rb.text
    assert "100 / 100" in rb.text


def test_exports_csv_json_pdf(env):
    cl = _login_client(env.app, "conmon_isso", env.pw)

    # 1. Formula-safe CSV export
    r_csv = cl.get("/compliance/conmon/export.csv")
    assert r_csv.status_code == 200
    assert "text/csv" in r_csv.headers.get("content-type", "")
    rows = list(csv.reader(io.StringIO(r_csv.text)))
    assert len(rows) == 8  # header + 7 items
    poam_row = [row for row in rows if "POAM-A1" in " ".join(row)]
    assert poam_row, "POAM-A1 row missing from CSV"
    # Verify raw formula injection cell is neutralized (title starts with "Overdue POA&M..." so also test direct _formula_safe)
    assert any(cell == "'=CMD|'/C calc'!A0" for row in rows[1:] for cell in row), "Expected escaped formula cell in CSV"
    # Also test a direct cmp_poam item whose formula cell is tested via build_conmon_csv on direct helper
    for row in rows[1:]:
        for cell in row:
            if cell:
                assert cell[0] not in ("=", "+", "-", "@", "\t", "\r"), f"Unescaped formula cell: {cell!r}"

    # 2. Structured JSON export with SHA-256 digest
    r_json = cl.get("/compliance/conmon/export.json")
    assert r_json.status_code == 200
    assert "application/json" in r_json.headers.get("content-type", "")
    doc = r_json.json()
    assert doc["schema"] == "mmit.conmon.readiness.export.v1"
    assert doc["org_id"] == env.org_a
    assert doc["readiness_score"] == 42
    assert doc["readiness_status"] == "not_ready"
    assert re.fullmatch(r"[0-9a-f]{64}", doc["report_sha256"])
    assert doc["count"] == len(doc["items"]) == 7

    # 3. Offline ReportLab PDF export
    r_pdf = cl.get("/compliance/conmon/export.pdf")
    assert r_pdf.status_code == 200
    assert "application/pdf" in r_pdf.headers.get("content-type", "")
    assert r_pdf.content.startswith(b"%PDF-")
    assert len(r_pdf.content) > 1500


def test_api_v1_compliance_conmon(env):
    # 401 without token -> ErrorEnvelope
    r401 = env.client.get("/api/v1/compliance/conmon")
    assert r401.status_code == 401
    e401 = r401.json()
    assert "error" in e401 and "request_id" in e401 and "detail" in e401
    assert e401["error"]["status"] == 401

    # 403 with wrong scope
    r403_scope = env.client.get(
        "/api/v1/compliance/conmon",
        headers={"Authorization": f"Bearer {env.tok_wrong_scope}"},
    )
    assert r403_scope.status_code == 403

    # 403 cross-org request
    r403_org = env.client.get(
        f"/api/v1/compliance/conmon?org_id={env.org_a}",
        headers={"Authorization": f"Bearer {env.tok_b}"},
    )
    assert r403_org.status_code == 403

    # 400 invalid pillar / severity
    r400 = env.client.get(
        "/api/v1/compliance/conmon?pillar=bogus",
        headers={"Authorization": f"Bearer {env.tok_a}"},
    )
    assert r400.status_code == 400

    # 200 Org A with pagination + headers
    r200 = env.client.get(
        "/api/v1/compliance/conmon?limit=2",
        headers={"Authorization": f"Bearer {env.tok_a}"},
    )
    assert r200.status_code == 200, r200.text
    assert r200.headers.get("X-API-Version") == "1"
    assert r200.headers.get("X-Request-Id")
    body = r200.json()
    assert body["readiness_score"] == 42
    assert body["readiness_status"] == "not_ready"
    assert body["total"] == 7
    assert len(body["items"]) == 2
    assert body["summary"]["org_id"] == env.org_a

    # 200 Org A filtered by pillar=poam
    r_poam = env.client.get(
        "/api/v1/compliance/conmon?pillar=poam",
        headers={"Authorization": f"Bearer {env.tok_a}"},
    )
    assert r_poam.status_code == 200
    assert r_poam.json()["total"] == 1
    assert r_poam.json()["items"][0]["pillar"] == "poam"

    # 200 Org B clean
    r_b = env.client.get(
        "/api/v1/compliance/conmon",
        headers={"Authorization": f"Bearer {env.tok_b}"},
    )
    assert r_b.status_code == 200
    bdoc = r_b.json()
    assert bdoc["readiness_score"] == 100
    assert bdoc["readiness_status"] == "ready"
    assert bdoc["items"] == []

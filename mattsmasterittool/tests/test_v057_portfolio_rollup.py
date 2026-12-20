"""Comprehensive test suite for Multi-Org MSP / Executive Portfolio Rollup (0.57.0-beta.1)."""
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


def _make_token(client, db, name: str, org_id: int, scopes: str, org_ids: str = "") -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, "portfolio-test", db.now()),
        )
        if org_ids:
            c.execute("UPDATE api_clients SET org_ids=? WHERE client_id=?", (org_ids, cid))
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
        tmp = tempfile.mkdtemp(prefix="mmit-v057-portfolio-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import conmon, portfolio
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    now_dt = datetime.now(timezone.utc)
    past_due = (now_dt - timedelta(days=12)).strftime("%Y-%m-%d")
    soon_20d = (now_dt + timedelta(days=20)).strftime("%Y-%m-%d")
    soon_45d = (now_dt + timedelta(days=45)).strftime("%Y-%m-%d")
    far_180d = (now_dt + timedelta(days=180)).strftime("%Y-%m-%d")
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    with db.conn() as c:
        # Ensure parent MSP org and three distinct tenant orgs
        c.execute("INSERT OR IGNORE INTO orgs(name, parent_id, ts) VALUES(?, NULL, ?)", ("MSP Parent Hub", now_iso))
        parent_id = int(c.execute("SELECT id FROM orgs WHERE name=?", ("MSP Parent Hub",)).fetchone()["id"])

        c.execute("INSERT OR IGNORE INTO orgs(name, parent_id, ts) VALUES(?, ?, ?)", ("Alpha Tenant", parent_id, now_iso))
        org_a = int(c.execute("SELECT id FROM orgs WHERE name=?", ("Alpha Tenant",)).fetchone()["id"])

        c.execute("INSERT OR IGNORE INTO orgs(name, parent_id, ts) VALUES(?, ?, ?)", ("Bravo Tenant", parent_id, now_iso))
        org_b = int(c.execute("SELECT id FROM orgs WHERE name=?", ("Bravo Tenant",)).fetchone()["id"])

        c.execute("INSERT OR IGNORE INTO orgs(name, parent_id, ts) VALUES(?, NULL, ?)", ("=Formula Tenant", now_iso))
        org_f = int(c.execute("SELECT id FROM orgs WHERE name=?", ("=Formula Tenant",)).fetchone()["id"])

        # Users: platform admin, single-org Executive (org_a), non-exec staff (Server, org_a), Customer (org_a)
        pw = "PortfolioTest!2026#Strong"
        pw_hash = db.hashpw(pw)
        users_spec = [
            ("portf_admin", "Admin", 1, None),
            ("portf_exec_a", "Executive", 0, org_a),
            ("portf_server_a", "Server", 0, org_a),
            ("portf_cust_a", "Customer", 0, org_a),
        ]
        for uname, grps, is_pa, oid in users_spec:
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',?,0,0,1)",
                (uname, pw_hash, uname, f"{uname}@example.test", grps, is_pa),
            )
            c.execute("DELETE FROM org_members WHERE username=?", (uname,))
            if oid is not None:
                c.execute(
                    "INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)",
                    (uname, oid, "operator"),
                )

        # Clean any prior test rows for org_a / org_b / org_f
        for tbl in ("poam_items", "findings", "backup_restore_tests", "backup_restore_schedules", "contracts", "fin_customer_contracts", "sam_entitlements"):
            try:
                c.execute(f"DELETE FROM {tbl} WHERE org_id IN (?,?,?)", (org_a, org_b, org_f))
            except Exception:
                pass

        # Org A ("Alpha Tenant"): healthy posture — 0 overdue POA&Ms, 0 High/Crit findings, passing CP-9, 1 expiring contract + 1 expiring license
        c.execute(
            "INSERT INTO backup_restore_tests(org_id, backup_name, backup_sha256, backup_format, status, integrity_ok, parity_status, audit_chain_status, actor, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (org_a, "alpha-nightly.mmitbk", "a" * 64, "mmitbk", "pass", 1, "pass", "ok", "portf_admin", now_iso),
        )
        c.execute(
            "INSERT OR REPLACE INTO backup_restore_schedules(org_id, enabled, cadence, backup_selector, alert_on_failure, last_run_at, last_status, updated_by, updated_at) "
            "VALUES(?,1,'weekly','latest',1,?,'pass','portf_admin',?)",
            (org_a, now_iso, now_iso),
        )
        c.execute(
            "INSERT INTO contracts(org_id, name, vendor, kind, category, cost, start, renewal_date, owner, notes) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (org_a, "Alpha Firewall Support", "VendorA", "Support", "Security", 12000.0, "2025-01-01", soon_20d, "ops", ""),
        )
        c.execute(
            "INSERT INTO contracts(org_id, name, vendor, kind, category, cost, start, renewal_date, owner, notes) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (org_a, "Alpha Long-Term Lease", "VendorA", "Lease", "Infra", 5000.0, "2025-01-01", far_180d, "ops", ""),
        )
        c.execute(
            "INSERT INTO sam_products(name, publisher, match_re, metric, org_id) VALUES(?,?,?,?,?)",
            ("Alpha EDR Agent", "SecVendor", "alpha-edr", "device", org_a),
        )
        prod_a = int(c.execute("SELECT last_insert_rowid()").fetchone()[0])
        c.execute(
            "INSERT INTO sam_entitlements(product_id, qty, unit_cost, po, vendor, start, end_date, org_id) VALUES(?,?,?,?,?,?,?,?)",
            (prod_a, 50, 25.0, "PO-A1", "SecVendor", "2025-01-01", soon_45d, org_a),
        )

        # Org B ("Bravo Tenant"): degraded posture — 2 overdue POA&Ms, 2 High/Crit findings, failing CP-9, 1 active expiring fin contract (+ 1 closed excluded)
        c.execute(
            "INSERT INTO poam_plans(org_id, system_name, created, updated, created_by) VALUES(?,?,?,?,?)",
            (org_b, "Bravo Boundary", now_iso, now_iso, "portf_admin"),
        )
        plan_b = int(c.execute("SELECT last_insert_rowid()").fetchone()[0])
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, scheduled_completion, risk_level, status, created, updated, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (plan_b, org_b, "POAM-B-1", "Overdue MFA rollout", "AC-2", past_due, "Critical", "Ongoing", now_iso, now_iso, "portf_admin"),
        )
        c.execute(
            "INSERT INTO poam_items(plan_id, org_id, item_key, weakness, security_control, scheduled_completion, risk_level, status, created, updated, created_by) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (plan_b, org_b, "POAM-B-2", "Overdue kernel patch", "SI-2", past_due, "High", "Ongoing", now_iso, now_iso, "portf_admin"),
        )
        c.execute(
            "INSERT INTO assets(name, ip, type, org_id) VALUES(?,?,?,?)",
            ("bravo-fw-01", "198.51.100.55", "firewall", org_b),
        )
        asset_b = int(c.execute("SELECT last_insert_rowid()").fetchone()[0])
        c.execute(
            "INSERT INTO findings(asset_id, source, ref, title, severity, status, cve, ts) VALUES(?,?,?,?,?,?,?,?)",
            (asset_b, "openscap", "CCE-90001", "Unpatched perimeter gateway", "Critical", "open", "", now_iso),
        )
        c.execute(
            "INSERT INTO findings(asset_id, source, ref, title, severity, status, cve, ts) VALUES(?,?,?,?,?,?,?,?)",
            (asset_b, "openscap", "CCE-90002", "Weak TLS cipher suite", "High", "open", "", now_iso),
        )
        c.execute(
            "INSERT INTO backup_restore_tests(org_id, backup_name, backup_sha256, backup_format, status, integrity_ok, parity_status, audit_chain_status, actor, created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (org_b, "bravo-nightly.mmitbk", "b" * 64, "mmitbk", "fail", 0, "fail", "broken", "portf_admin", now_iso),
        )
        c.execute(
            "INSERT INTO fin_customer_contracts(org_id, name, kind, start, end_date, value, status, created) VALUES(?,?,?,?,?,?,?,?)",
            (org_b, "Bravo Managed SOC", "MSP", "2025-01-01", soon_20d, 48000.0, "Active", now_iso),
        )
        c.execute(
            "INSERT INTO fin_customer_contracts(org_id, name, kind, start, end_date, value, status, created) VALUES(?,?,?,?,?,?,?,?)",
            (org_b, "Bravo Closed Legacy", "MSP", "2024-01-01", soon_20d, 10000.0, "Closed", now_iso),
        )

    tok_parent = _make_token(client, db, "parent_comp", parent_id, "compliance:read")
    tok_org_a = _make_token(client, db, "orga_comp", org_a, "compliance:read")
    tok_no_scope = _make_token(client, db, "orga_noscope", org_a, "tickets:read")

    ns = SimpleNamespace(
        app=main_mod.app,
        db=db,
        conmon=conmon,
        portfolio=portfolio,
        client=client,
        parent_id=parent_id,
        org_a=org_a,
        org_b=org_b,
        org_f=org_f,
        pw=pw,
        tok_parent=tok_parent,
        tok_org_a=tok_org_a,
        tok_no_scope=tok_no_scope,
    )
    yield ns
    client.__exit__(None, None, None)


def test_multi_org_aggregation_and_alphabetical_order(env):
    with env.db.conn() as c:
        res = env.portfolio.build_portfolio_rollup(c, [env.org_b, env.org_a, env.org_f], expiring_days=60)
        cm_a = env.conmon.build_conmon_readiness(c, env.org_a)
        cm_b = env.conmon.build_conmon_readiness(c, env.org_b)

    names = [r["org_name"] for r in res["items"]]
    assert names == sorted(names, key=lambda s: s.lower()), f"Expected alphabetical order, got {names}"

    by_id = {r["org_id"]: r for r in res["items"]}
    a = by_id[env.org_a]
    b = by_id[env.org_b]

    # Org A assertions
    assert a["readiness_score"] == cm_a["readiness_score"]
    assert a["readiness_status"] == cm_a["readiness_status"]
    assert a["overdue_poams"] == 0
    assert a["open_high_critical_findings"] == 0
    assert a["cp9_latest_status"] in ("pass", "passed")
    assert a["cp9_schedule_enabled"] is True
    assert a["cp9_passing_runs"] == 1
    assert a["cp9_failing_runs"] == 0
    assert a["expiring_contracts_count"] == 1  # far_180d excluded
    assert a["expiring_licenses_count"] == 1
    assert a["expiring_total"] == 2

    # Org B assertions
    assert b["readiness_score"] == cm_b["readiness_score"]
    assert b["readiness_status"] == cm_b["readiness_status"]
    assert b["overdue_poams"] >= 2
    assert b["open_critical_findings"] >= 1
    assert b["open_high_findings"] >= 1
    assert b["open_high_critical_findings"] >= 2
    assert b["cp9_latest_status"] in ("fail", "failed")
    assert b["cp9_failing_runs"] == 1
    assert b["expiring_contracts_count"] == 1  # Closed contract excluded
    assert b["expiring_licenses_count"] == 0

    # Summary rollup math
    s = res["summary"]
    assert s["visible_orgs"] == 3
    assert s["total_overdue_poams"] == sum(r["overdue_poams"] for r in res["items"])
    assert s["total_open_high_critical_findings"] == sum(r["open_high_critical_findings"] for r in res["items"])
    assert s["failing_cp9_orgs"] == 1
    assert s["total_expiring_contracts"] == 2
    assert s["total_expiring_licenses"] == 1
    assert s["total_expiring_contracts_licenses"] == 3
    expected_avg = round(sum(r["readiness_score"] for r in res["items"]) / 3, 1)
    assert s["avg_readiness_score"] == expected_avg


def test_web_rbac_and_strict_tenant_isolation(env):
    # Non-exec staff (Server) and Customer are strictly rejected (403)
    for uname in ("portf_server_a", "portf_cust_a"):
        cl = _login_client(env.app, uname, env.pw)
        for path in ("/portfolio", "/portfolio/export.csv", "/portfolio/export.json", "/portfolio/export.pdf"):
            r = cl.get(path)
            assert r.status_code == 403, f"{uname} should get 403 on {path}, got {r.status_code}"

    # Single-org Executive (org_a only) sees ONLY org_a and NEVER org_b or org_f
    cl_exec = _login_client(env.app, "portf_exec_a", env.pw)
    r_html = cl_exec.get("/portfolio")
    assert r_html.status_code == 200
    assert "Alpha Tenant" in r_html.text
    assert "Bravo Tenant" not in r_html.text
    assert "=Formula Tenant" not in r_html.text
    _assert_strict_csp_and_wcag(r_html.text)

    # Requesting org_b explicitly must return 403 with zero leakage
    for path in (
        f"/portfolio?org_id={env.org_b}",
        f"/portfolio/export.csv?org_id={env.org_b}",
        f"/portfolio/export.json?org_id={env.org_b}",
        f"/portfolio/export.pdf?org_id={env.org_b}",
    ):
        r_forb = cl_exec.get(path)
        assert r_forb.status_code == 403, f"Expected 403 for {path}, got {r_forb.status_code}"
        assert "Bravo Tenant" not in r_forb.text

    # Single-org Executive exports contain ONLY org_a
    r_json = cl_exec.get("/portfolio/export.json")
    assert r_json.status_code == 200
    doc = r_json.json()
    assert [it["org_id"] for it in doc["items"]] == [env.org_a]
    assert "Bravo Tenant" not in r_json.text

    # Link from /exec to /portfolio exists
    r_exec = cl_exec.get("/exec")
    assert r_exec.status_code == 200
    assert 'href="/portfolio"' in r_exec.text


def test_exports_formula_neutralization_sha256_and_pdf(env):
    cl_admin = _login_client(env.app, "portf_admin", env.pw)

    r_page = cl_admin.get("/portfolio")
    assert r_page.status_code == 200
    assert "Alpha Tenant" in r_page.text
    assert "Bravo Tenant" in r_page.text
    assert "=Formula Tenant" in r_page.text
    _assert_strict_csp_and_wcag(r_page.text)

    # CSV export neutralizes leading '=' formula
    r_csv = cl_admin.get("/portfolio/export.csv")
    assert r_csv.status_code == 200
    assert "text/csv" in r_csv.headers.get("content-type", "")
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    formula_rows = [row for row in rows if "Formula Tenant" in row["org_name"]]
    assert len(formula_rows) == 1
    assert formula_rows[0]["org_name"].startswith("'="), f"Formula not neutralized: {formula_rows[0]['org_name']!r}"

    # JSON export has deterministic report_sha256
    r_json = cl_admin.get("/portfolio/export.json")
    assert r_json.status_code == 200
    doc = r_json.json()
    digest = doc.pop("report_sha256", "")
    assert len(digest) == 64 and re.fullmatch(r"[0-9a-f]{64}", digest)
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert digest == hashlib.sha256(canonical).hexdigest()

    # PDF export produces valid offline ReportLab PDF
    r_pdf = cl_admin.get("/portfolio/export.pdf")
    assert r_pdf.status_code == 200
    assert "application/pdf" in r_pdf.headers.get("content-type", "")
    assert r_pdf.content.startswith(b"%PDF-")
    assert len(r_pdf.content) > 1000


def test_api_v1_portfolio_summary_isolation_pagination_and_scopes(env):
    # Unauthenticated -> 401
    r_unauth = env.client.get("/api/v1/portfolio/summary")
    assert r_unauth.status_code == 401

    # Missing compliance:read scope -> 403
    r_noscope = env.client.get(
        "/api/v1/portfolio/summary",
        headers={"Authorization": f"Bearer {env.tok_no_scope}"},
    )
    assert r_noscope.status_code == 403

    # Single-org token (org_a) -> sees ONLY org_a, zero leakage
    r_a = env.client.get(
        "/api/v1/portfolio/summary",
        headers={"Authorization": f"Bearer {env.tok_org_a}"},
    )
    assert r_a.status_code == 200, r_a.text
    assert r_a.headers.get("X-API-Version") == "1"
    assert r_a.headers.get("X-Request-Id")
    body_a = r_a.json()
    assert [it["org_id"] for it in body_a["items"]] == [env.org_a]
    assert body_a["summary"]["visible_orgs"] == 1
    assert "Bravo Tenant" not in r_a.text

    # Single-org token requesting org_b -> 403 forbidden
    r_a_other = env.client.get(
        f"/api/v1/portfolio/summary?org_id={env.org_b}",
        headers={"Authorization": f"Bearer {env.tok_org_a}"},
    )
    assert r_a_other.status_code == 403
    assert "Bravo Tenant" not in r_a_other.text

    # Parent MSP token -> sees subtree (parent, org_a, org_b), NOT unrelated org_f
    r_p = env.client.get(
        "/api/v1/portfolio/summary?limit=2",
        headers={"Authorization": f"Bearer {env.tok_parent}"},
    )
    assert r_p.status_code == 200, r_p.text
    body_p = r_p.json()
    assert len(body_p["items"]) == 2
    assert body_p["summary"]["visible_orgs"] == 3
    assert all(it["org_id"] != env.org_f for it in body_p["items"])

    # Parent MSP token requesting unrelated org_f -> 403
    r_p_f = env.client.get(
        f"/api/v1/portfolio/summary?org_id={env.org_f}",
        headers={"Authorization": f"Bearer {env.tok_parent}"},
    )
    assert r_p_f.status_code == 403

    # Invalid status parameter -> 400
    r_bad = env.client.get(
        "/api/v1/portfolio/summary?status=bogus",
        headers={"Authorization": f"Bearer {env.tok_org_a}"},
    )
    assert r_bad.status_code == 400

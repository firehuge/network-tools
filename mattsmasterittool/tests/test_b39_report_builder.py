"""Comprehensive unit + FastAPI TestClient suite for the Custom Report Builder
(allowlist-only SQL compiler, safe joins, calculated columns, tenant isolation,
RBAC & PII column gating, saved views, formula-safe CSV/XLSX/JSON/PDF exports,
CSP/CSRF UI checks, report scheduling, and /api/v1/ endpoints)."""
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

import pytest
from fastapi.testclient import TestClient

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _csrf(html: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert m, "csrf_token hidden input not found"
    return m.group(1)


@pytest.fixture(scope="module")
def app_env():
    tmpdir = tempfile.mkdtemp(prefix="mmit-rb-test-")
    old_db = os.environ.get("ITOPS_DB")
    os.environ["ITOPS_DB"] = os.path.join(tmpdir, "itops.db")

    import app.db as db
    db.DB_PATH = os.environ["ITOPS_DB"]
    db.DATA_DIR = tmpdir

    import app.main as main
    import app.p4 as p4
    import app.p4.report_builder as rb
    import app.p4.tenancy as ten

    db.init()
    p4.init13()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(1, 'Alpha Tenant')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(2, 'Beta Tenant')")

    def _mk_user(username: str, groups: str, org_id: int, platform_admin: int = 0):
        pw = db.hashpw("Str0ngTestPass!2026")
        db.ex(
            "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin) "
            "VALUES(?,?,?,?,?,'local',?)",
            (username, pw, username, f"{username}@example.test", groups, platform_admin),
        )
        db.ex("DELETE FROM org_members WHERE username=?", (username,))
        db.ex("INSERT OR REPLACE INTO org_members(org_id, username, role) VALUES(?,?,?)", (org_id, username, "member"))

    _mk_user("rb_admin", "Admin", 1, platform_admin=0)
    _mk_user("rb_server", "Server", 1)
    _mk_user("rb_auditor", "Auditor", 1)
    _mk_user("rb_finance", "Finance", 1)
    _mk_user("rb_customer", "Customer", 1)
    _mk_user("rb_beta", "Server", 2)

    # Seed synthetic data in Org 1 and Org 2 across all 10 primary entities + joined tables
    with db.conn() as c:
        # Assets (Org 1 & Org 2, including formula-injection name)
        c.execute(
            "INSERT INTO assets(id, name, type, vendor, model, ip, site, owner_group, eol_date, cost, status, criticality, assigned_to, org_id) "
            "VALUES(101, 'web-alpha-01', 'server', 'Linux', 'VM', '192.0.2.10', 'DC-North', 'Server', '2027-01-15', 1200.0, 'up', 'high', 'alice.smith', 1)"
        )
        c.execute(
            "INSERT INTO assets(id, name, type, vendor, model, ip, site, owner_group, eol_date, cost, status, criticality, assigned_to, org_id) "
            "VALUES(102, '=CMD|'' /C calc''!A0', 'firewall', 'VendorA', 'FW-1', '192.0.2.11', 'DC-North', 'Network', '2026-12-31', 5000.0, 'up', 'critical', 'bob.jones', 1)"
        )
        c.execute(
            "INSERT INTO assets(id, name, type, vendor, model, ip, site, owner_group, eol_date, cost, status, criticality, assigned_to, org_id) "
            "VALUES(201, 'beta-secret-host', 'server', 'Linux', 'VM', '198.51.100.20', 'DC-South', 'Server', '2028-06-01', 9000.0, 'up', 'high', 'beta.owner', 2)"
        )

        # CVEs + asset_cves
        c.execute("INSERT OR IGNORE INTO cves(cve_id, summary, cvss, severity, kev, kev_due) VALUES('CVE-2026-0001', 'Test Critical CVE', 9.8, 'Critical', 1, '2026-12-30')")
        c.execute("INSERT OR IGNORE INTO cves(cve_id, summary, cvss, severity, kev, kev_due) VALUES('CVE-2026-0002', 'Beta CVE', 7.5, 'High', 0, NULL)")
        c.execute("INSERT OR IGNORE INTO asset_cves(asset_id, cve_id, status, first_seen, bod_due) VALUES(101, 'CVE-2026-0001', 'Open', '2026-12-01', '2026-12-28')")
        c.execute("INSERT OR IGNORE INTO asset_cves(asset_id, cve_id, status, first_seen, bod_due) VALUES(201, 'CVE-2026-0002', 'Open', '2026-12-02', '2027-01-10')")

        # POA&Ms
        c.execute(
            "INSERT INTO poam_items(id, plan_id, org_id, item_key, weakness, security_control, poc, scheduled_completion, risk_level, est_cost, status, asset_id, created, updated) "
            "VALUES(301, 1, 1, 'POAM-001', 'Missing TLS 1.3', 'SC-8', 'sec.lead@example.test', '2027-02-01', 'High', 2500.0, 'Open', 101, '2026-12-01', '2026-12-10')"
        )
        c.execute(
            "INSERT INTO poam_items(id, plan_id, org_id, item_key, weakness, security_control, poc, scheduled_completion, risk_level, est_cost, status, asset_id, created, updated) "
            "VALUES(302, 1, 2, 'POAM-BETA', 'Beta Weakness', 'AC-2', 'beta@example.test', '2027-03-01', 'Medium', 1000.0, 'Open', 201, '2026-12-01', '2026-12-10')"
        )

        # Contracts + Cost Rollups (fin_budget_lines + fin_order_lines)
        c.execute(
            "INSERT INTO contracts(id, name, vendor, kind, category, cost, start, renewal_date, owner, asset_id, tbm_tower, org_id) "
            "VALUES(401, '+Support Gold', 'VendorA', 'Support', 'Infrastructure', 10000.0, '2026-01-01', '2027-01-01', 'contract.mgr', 101, 'Compute', 1)"
        )
        c.execute(
            "INSERT INTO contracts(id, name, vendor, kind, category, cost, start, renewal_date, owner, asset_id, tbm_tower, org_id) "
            "VALUES(402, 'Beta Contract', 'VendorB', 'Support', 'Network', 50000.0, '2026-01-01', '2027-06-01', 'beta.mgr', 201, 'Network', 2)"
        )
        # Cross-tenant contract pointing at asset 101 (must NEVER leak into Org 1 join!)
        c.execute(
            "INSERT INTO contracts(id, name, vendor, kind, category, cost, start, renewal_date, owner, asset_id, tbm_tower, org_id) "
            "VALUES(403, 'CrossTenantLeak', 'VendorX', 'Support', 'Security', 99999.0, '2026-01-01', '2027-06-01', 'leak.mgr', 101, 'Security', 2)"
        )
        c.execute("INSERT INTO fin_budget_lines(id, fy, cost_center, contract_id, category, amount, owner, org_id) VALUES(501, '2026', 'CC-1', 401, 'Infra', 10000.0, 'fin', 1)")
        c.execute("INSERT INTO fin_order_lines(id, order_id, description, qty, unit_cost, received_qty, contract_id) VALUES(601, 1, 'Annual Support', 10, 800.0, 6, 401)")

        # Licenses (sam_products + sam_entitlements)
        c.execute("INSERT INTO sam_products(id, name, publisher, metric, org_id) VALUES(701, 'ServerOS Pro', 'VendorOS', 'device', 1)")
        c.execute("INSERT INTO sam_entitlements(id, product_id, qty, unit_cost, po, vendor, start, end_date, contract_id, org_id) VALUES(701, 701, 50, 120.0, 'PO-100', 'VendorOS', '2026-01-01', '2027-01-01', 401, 1)")

        # Incidents (tickets)
        c.execute(
            "INSERT INTO tickets(id, ticket_key, title, ticket_type, priority, status, group_name, requester, assignee, created, due, asset_id, major, org_id) "
            "VALUES(801, 'INC-001', '-2+3 Latency spike', 'incident', 'P1', 'Open', 'Server', 'user.one', 'rb_server', '2026-12-18', '2026-12-20', 101, 1, 1)"
        )

        # Changes
        c.execute(
            "INSERT INTO changes(id, change_key, title, change_type, risk, status, requester, start, end, risk_score, pir_status, created, org_id) "
            "VALUES(901, 'CHG-001', '@SUM(1+1) Firewall patch', 'Normal', 'Medium', 'Approved', 'rb_server', '2026-12-20', '2026-12-21', 45, 'Pending', '2026-12-18', 1)"
        )

        # Certs
        c.execute(
            "INSERT INTO certs(id, name, host, port, subject, issuer, key_type, key_size, not_before, not_after, status, owner_group, asset_id, auto_renew, org_id) "
            "VALUES(1001, 'web-alpha-tls', '192.0.2.10', 443, 'CN=web-alpha.example.test', 'Lab CA', 'RSA', 2048, '2026-01-01', '2027-01-19', 'valid', 'Server', 101, 1, 1)"
        )
        c.execute(
            "INSERT INTO certs(id, name, host, port, subject, issuer, key_type, key_size, not_before, not_after, status, owner_group, asset_id, auto_renew, org_id) "
            "VALUES(1002, 'beta-cert-leak', '198.51.100.20', 443, 'CN=beta.example.test', 'Beta CA', 'RSA', 2048, '2026-01-01', '2027-05-01', 'valid', 'Server', 101, 0, 2)"
        )

        # Container workloads
        c.execute(
            "INSERT INTO container_workloads(id, tenant_id, host_asset_id, cluster_name, mode, runtime, namespace, pod_name, container_name, image, state, restart_count, pod_ip, privileged, run_as_root, findings_count, last_seen, updated_at) "
            "VALUES(1101, 1, 101, 'prod-k8s', 'daemonset', 'containerd', 'payments', 'api-01', 'app', 'registry.example.test/api:1.2', 'Running', 0, '192.0.2.50', 0, 0, 1, '2026-12-19', '2026-12-19')"
        )

        # Agent listeners
        c.execute(
            "INSERT INTO agent_listeners(id, org_id, asset_id, proto, bind_addr, port, pid, process_name, unit_name, state, collected_ts) "
            "VALUES(1201, 1, 101, 'tcp', '192.0.2.10', 443, 1042, 'nginx', 'nginx.service', 'LISTEN', '2026-12-19T00:00:00Z')"
        )

    def _issue_token(org_id: int, scopes: list[str], name: str = "rb-client") -> str:
        tok_str = f"mmit_pat_rb_{name}_{org_id}_token"
        th = hashlib.sha256(tok_str.encode()).hexdigest()
        db.ex(
            "INSERT OR REPLACE INTO api_tokens(token_hash, client_id, org_id, scopes, exp, kind, created) VALUES(?,?,?,?,?,'pat',?)",
            (th, f"cli-{name}-{org_id}", org_id, " ".join(scopes), 4102444800.0, db.now()),
        )
        return tok_str

    def _login(username: str) -> TestClient:
        tc = TestClient(main.app)
        r0 = tc.get("/login")
        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', r0.text)
        csrf = m.group(1) if m else ""
        r = tc.post(
            "/login",
            data={"username": username, "password": "Str0ngTestPass!2026", "csrf_token": csrf},
            follow_redirects=False,
        )
        assert r.status_code in (302, 303), f"login failed for {username}: {r.status_code}"
        return tc

    yield {
        "db": db,
        "main": main,
        "rb": rb,
        "ten": ten,
        "login": _login,
        "issue_token": _issue_token,
        "tmpdir": tmpdir,
    }

    if old_db is None:
        os.environ.pop("ITOPS_DB", None)
    else:
        os.environ["ITOPS_DB"] = old_db
    shutil.rmtree(tmpdir, ignore_errors=True)


# ---------------- 1. Allowlist & SQL Injection Rejection ----------------
def test_rejects_unknown_entity_column_join_operator_and_sqli(app_env):
    rb = app_env["rb"]

    for bad_entity in ("users", "sqlite_master", "assets; DROP TABLE assets;--", "assets UNION SELECT * FROM users"):
        with pytest.raises(rb.ReportBuilderError):
            rb.execute_report(base_entity=bad_entity, allowed_orgs={1})

    for bad_col in ("assets.password", "assets.id; SELECT 1", "1=1", "users.pw_hash"):
        with pytest.raises(rb.ReportBuilderError):
            rb.execute_report(base_entity="assets", columns=[bad_col], allowed_orgs={1})

    for bad_join in ("assets->users", "contracts->certs", "assets->contracts; DROP TABLE users"):
        with pytest.raises(rb.ReportBuilderError):
            rb.execute_report(base_entity="assets", joins=[bad_join], allowed_orgs={1})

    for bad_op in ("OR 1=1", "UNION", "LIKE", "; DROP TABLE assets", "REGEXP"):
        with pytest.raises(rb.ReportBuilderError):
            rb.execute_report(
                base_entity="assets",
                filters=[{"column": "assets.name", "op": bad_op, "value": "x"}],
                allowed_orgs={1},
            )

    with pytest.raises(rb.ReportBuilderError):
        rb.execute_report(
            base_entity="assets",
            calc_columns=[{"name": "evil", "fn": "eval", "args": ["assets.cost"]}],
            allowed_orgs={1},
        )

    # SQLi string inside a parameterized filter value must be treated strictly as literal data
    res = rb.execute_report(
        base_entity="assets",
        columns=["assets.id", "assets.name"],
        filters=[{"column": "assets.name", "op": "=", "value": "' OR '1'='1'; DROP TABLE assets;--"}],
        allowed_orgs={1},
    )
    assert res["count"] == 0


# ---------------- 2. All 10 Entities, Safe Joins & Calculated Columns ----------------
def test_all_primary_entities_and_safe_joins(app_env):
    rb = app_env["rb"]
    for entity in (
        "assets", "vulnerabilities", "poams", "contracts", "licenses",
        "incidents", "changes", "certs", "container_workloads", "agent_listeners",
    ):
        res = rb.execute_report(base_entity=entity, allowed_orgs={1})
        assert res["count"] >= 1, f"Expected >=1 row for {entity}"

    # assets -> contracts + certs + vulnerabilities + agent_listeners
    joined = rb.execute_report(
        base_entity="assets",
        joins=["assets->contracts", "assets->certs", "assets->vulnerabilities", "assets->agent_listeners"],
        columns=[
            "assets.name", "contracts.name", "certs.name",
            "vulnerabilities.cve_id", "agent_listeners.port",
        ],
        filters=[{"column": "assets.id", "op": "=", "value": 101}],
        allowed_orgs={1},
    )
    assert joined["count"] == 1
    row = joined["rows"][0]
    assert row["assets.name"] == "web-alpha-01"
    assert row["contracts.name"] == "+Support Gold"
    assert row["certs.name"] == "web-alpha-tls"
    assert row["vulnerabilities.cve_id"] == "CVE-2026-0001"
    assert row["agent_listeners.port"] == 443

    # poams -> assets + vulnerabilities
    poam_j = rb.execute_report(
        base_entity="poams",
        joins=["poams->assets", "poams->vulnerabilities"],
        columns=["poams.item_key", "assets.name", "vulnerabilities.cve_id"],
        allowed_orgs={1},
    )
    assert poam_j["count"] == 1
    assert poam_j["rows"][0]["assets.name"] == "web-alpha-01"
    assert poam_j["rows"][0]["vulnerabilities.cve_id"] == "CVE-2026-0001"


def test_calculated_columns_and_cost_rollups(app_env):
    rb = app_env["rb"]
    ref_day = dt.date(2026, 12, 19)
    res = rb.execute_report(
        base_entity="contracts",
        joins=["contracts->cost_rollups"],
        columns=[
            "contracts.name", "contracts.renewal_date",
            "cost_rollups.budget_amount", "cost_rollups.committed_amount", "cost_rollups.actual_amount",
        ],
        calc_columns=[
            {"name": "days_to_renew", "label": "Days to Renew", "fn": "days_until", "args": ["contracts.renewal_date"]},
            {"name": "pct_spent", "label": "% Budget Spent", "fn": "pct", "args": ["cost_rollups.actual_amount", "cost_rollups.budget_amount"]},
            {"name": "remaining", "label": "Budget Remaining", "fn": "diff", "args": ["cost_rollups.budget_amount", "cost_rollups.actual_amount"]},
            {"name": "tower_or_default", "label": "Tower", "fn": "coalesce", "args": ["contracts.tbm_solution", "Unassigned"]},
        ],
        allowed_orgs={1},
        today=ref_day,
    )
    assert res["count"] == 1
    r = res["rows"][0]
    assert r["cost_rollups.budget_amount"] == 10000.0
    assert r["cost_rollups.committed_amount"] == 8000.0
    assert r["cost_rollups.actual_amount"] == 4800.0
    assert r["days_to_renew"] == 13  # 2027-01-01 - 2026-12-19
    assert r["pct_spent"] == 48.0
    assert r["remaining"] == 5200.0
    assert r["tower_or_default"] == "Unassigned"


# ---------------- 3. Filters, Sorting, Row Caps & Tenant Isolation ----------------
def test_filters_sorting_and_tenant_isolation(app_env):
    rb = app_env["rb"]

    # contains, !=, >, in, is_not_null
    res = rb.execute_report(
        base_entity="assets",
        columns=["assets.id", "assets.name", "assets.cost"],
        filters=[
            {"column": "assets.site", "op": "contains", "value": "north"},
            {"column": "assets.cost", "op": ">", "value": 1000},
            {"column": "assets.type", "op": "in", "value": ["server", "firewall"]},
            {"column": "assets.eol_date", "op": "is_not_null"},
        ],
        sort=[{"column": "assets.cost", "dir": "desc"}],
        allowed_orgs={1},
    )
    assert [r["assets.id"] for r in res["rows"]] == [102, 101]

    # Tenant isolation: Org 1 NEVER sees Org 2 assets, contracts (even with asset_id=101!), or certs
    res_j = rb.execute_report(
        base_entity="assets",
        joins=["assets->contracts", "assets->certs"],
        columns=["assets.id", "assets.name", "contracts.name", "certs.name"],
        allowed_orgs={1},
    )
    names = {r["assets.name"] for r in res_j["rows"]}
    cnames = {r["contracts.name"] for r in res_j["rows"]}
    cert_names = {r["certs.name"] for r in res_j["rows"]}
    assert "beta-secret-host" not in names
    assert "CrossTenantLeak" not in cnames
    assert "beta-cert-leak" not in cert_names

    # Row cap enforcement
    capped = rb.execute_report(base_entity="assets", columns=["assets.id"], allowed_orgs={1}, limit=1, max_cap=1)
    assert capped["count"] == 1
    assert capped["truncated"] is True


# ---------------- 4. Formula-Injection-Safe Exports (CSV, XLSX, JSON, PDF) ----------------
def test_formula_injection_neutralized_in_csv_and_xlsx(app_env):
    rb = app_env["rb"]
    res = rb.execute_report(
        base_entity="assets",
        joins=["assets->contracts"],
        columns=["assets.name", "contracts.name"],
        allowed_orgs={1},
    )

    csv_bytes, ctype, _ = rb.render_export(res, "csv", "Formula Test", "rb_admin")
    assert "text/csv" in ctype
    parsed = list(csv.reader(io.StringIO(csv_bytes.decode("utf-8"))))
    flat_cells = [cell for row in parsed[1:] for cell in row]
    assert any(c.startswith("'=CMD|") for c in flat_cells), f"Expected neutralized '=' cell, got {flat_cells}"
    assert any(c.startswith("'+Support Gold") for c in flat_cells), f"Expected neutralized '+' cell, got {flat_cells}"
    assert not any(c.startswith("=CMD") or c.startswith("+Support") for c in flat_cells)

    xlsx_bytes, xtype, _ = rb.render_export(res, "xlsx", "Formula Test", "rb_admin")
    assert "spreadsheetml" in xtype
    from openpyxl import load_workbook
    wb = load_workbook(io.BytesIO(xlsx_bytes))
    ws = wb.active
    xlsx_vals = [str(cell.value or "") for row in ws.iter_rows(min_row=2) for cell in row]
    assert any(v.startswith("'=CMD|") for v in xlsx_vals)
    assert any(v.startswith("'+Support Gold") for v in xlsx_vals)

    json_bytes, jtype, _ = rb.render_export(res, "json", "Formula Test", "rb_admin")
    assert jtype == "application/json"
    jdoc = json.loads(json_bytes.decode("utf-8"))
    assert jdoc["count"] == res["count"]

    pdf_bytes, ptype, _ = rb.render_export(res, "pdf", "Formula Test", "rb_admin")
    assert ptype == "application/pdf"
    assert pdf_bytes.startswith(b"%PDF-")


# ---------------- 5. UI Flow, CSP, CSRF, RBAC, PII Gating & Scheduling ----------------
def test_ui_builder_csp_rbac_saved_views_and_schedule(app_env):
    login = app_env["login"]
    db = app_env["db"]

    # Customer-only user is forbidden
    cust = login("rb_customer")
    assert cust.get("/reports/builder").status_code == 403

    # /reports links to /reports/builder
    srv = login("rb_server")
    r_cat = srv.get("/reports")
    assert r_cat.status_code == 200
    assert "/reports/builder" in r_cat.text

    # GET /reports/builder: CSP-safe (no inline <script> or style="") and no internal B-nn IDs
    r_ui = srv.get("/reports/builder?entity=assets")
    assert r_ui.status_code == 200
    tpl_src = open(os.path.join(ROOT, "app", "templates", "report_builder.html")).read()
    assert "<script" not in tpl_src.lower()
    assert 'style="' not in tpl_src.lower()
    assert not re.search(r"<script(?![^>]*(?:\bsrc=|\bnonce=))[^>]*>", r_ui.text, re.IGNORECASE)
    assert "B-39" not in r_ui.text
    # Non-privileged Server user should NOT see sensitive assigned_to column
    assert "assets.assigned_to" not in r_ui.text

    # Admin user DOES see sensitive assigned_to column
    adm = login("rb_admin")
    r_adm_ui = adm.get("/reports/builder?entity=assets")
    assert r_adm_ui.status_code == 200
    assert "assets.assigned_to" in r_adm_ui.text

    # Preview via UI POST with CSRF
    tok = _csrf(r_ui.text)
    r_prev = srv.post(
        "/reports/builder/preview",
        data={
            "csrf_token": tok,
            "base_entity": "assets",
            "columns": ["assets.name", "assets.site"],
            "filter_column": "assets.site",
            "filter_op": "=",
            "filter_value": "DC-North",
        },
    )
    assert r_prev.status_code == 200
    assert "web-alpha-01" in r_prev.text

    # Save a Role-restricted report (Auditor only) as Admin
    adm_tok = _csrf(r_adm_ui.text)
    r_save = adm.post(
        "/reports/builder/save",
        data={
            "csrf_token": adm_tok,
            "name": "Auditor Only Assets",
            "description": "Restricted to Auditors",
            "base_entity": "assets",
            "columns": ["assets.name", "assets.eol_date"],
            "visibility": "role",
            "allowed_roles": ["Auditor"],
        },
        follow_redirects=False,
    )
    assert r_save.status_code == 303
    loc = r_save.headers["location"]
    rid = int(loc.split("/reports/builder/")[1].split("?")[0])

    # Auditor can open & export it
    aud = login("rb_auditor")
    assert aud.get(f"/reports/builder/{rid}").status_code == 200
    r_exp = aud.get(f"/reports/builder/{rid}/export?fmt=csv")
    assert r_exp.status_code == 200
    assert "web-alpha-01" in r_exp.text

    # Unauthorized role (Finance) in same org gets 403
    fin = login("rb_finance")
    assert fin.get(f"/reports/builder/{rid}").status_code == 403
    assert fin.get(f"/reports/builder/{rid}/export?fmt=csv").status_code == 403

    # Cross-tenant user (Org 2) gets 404
    beta = login("rb_beta")
    assert beta.get(f"/reports/builder/{rid}").status_code == 404

    # Schedule saved custom report as Admin -> creates rs_schedules row
    r_adm_detail = adm.get(f"/reports/builder/{rid}")
    adm_detail_tok = _csrf(r_adm_detail.text)
    r_sched = adm.post(
        f"/reports/builder/{rid}/schedule",
        data={"csrf_token": adm_detail_tok, "freq": "weekly", "fmt": "csv", "at_time": "09:30"},
        follow_redirects=False,
    )
    assert r_sched.status_code == 303
    sched_row = db.q("SELECT * FROM rs_schedules WHERE report_key=?", (f"custom_report:{rid}",), one=True)
    assert sched_row is not None
    assert sched_row["org_id"] == 1
    assert sched_row["fmt"] == "csv"

    # Non-owner non-admin (Auditor) cannot delete
    r_aud_page = aud.get(f"/reports/builder/{rid}")
    aud_tok = _csrf(r_aud_page.text)
    assert aud.post(f"/reports/builder/{rid}/delete", data={"csrf_token": aud_tok}, follow_redirects=False).status_code == 403

    # Owner (Admin) deletes cleanly
    r_adm_detail = adm.get(f"/reports/builder/{rid}")
    r_del = adm.post(f"/reports/builder/{rid}/delete", data={"csrf_token": _csrf(r_adm_detail.text)}, follow_redirects=False)
    assert r_del.status_code == 303
    assert adm.get(f"/reports/builder/{rid}").status_code == 404


# ---------------- 6. /api/v1/report-builder/* Endpoints ----------------
def test_api_v1_report_builder_endpoints(app_env):
    main = app_env["main"]
    issue_token = app_env["issue_token"]

    tok_read = issue_token(1, ["reports:read"], name="read1")
    tok_rw = issue_token(1, ["reports:read", "reports:write", "pii:read"], name="rw1")
    tok_org2 = issue_token(2, ["reports:read", "reports:write"], name="rw2")

    with TestClient(main.app) as tc:
        # Unauthenticated rejected
        assert tc.get("/api/v1/report-builder/schema").status_code == 401

        # Schema without pii:read excludes sensitive columns
        r_schema = tc.get("/api/v1/report-builder/schema", headers={"Authorization": f"Bearer {tok_read}"})
        assert r_schema.status_code == 200
        sdata = r_schema.json()
        assert "assets" in sdata["entities"]
        assert "contracts->cost_rollups" in sdata["joins"]
        asset_col_keys = {c["key"] for c in sdata["entities"]["assets"]["columns"]}
        assert "assets.assigned_to" not in asset_col_keys

        # Schema with pii:read includes sensitive columns
        r_schema_pii = tc.get("/api/v1/report-builder/schema", headers={"Authorization": f"Bearer {tok_rw}"})
        assert r_schema_pii.status_code == 200
        pii_col_keys = {c["key"] for c in r_schema_pii.json()["entities"]["assets"]["columns"]}
        assert "assets.assigned_to" in pii_col_keys

        # Preview valid query
        r_prev = tc.post(
            "/api/v1/report-builder/preview",
            headers={"Authorization": f"Bearer {tok_read}"},
            json={
                "base_entity": "contracts",
                "joins": ["contracts->cost_rollups"],
                "columns": ["contracts.name", "cost_rollups.budget_amount", "cost_rollups.actual_amount"],
                "calc_columns": [{"name": "pct_used", "fn": "pct", "args": ["cost_rollups.actual_amount", "cost_rollups.budget_amount"]}],
            },
        )
        assert r_prev.status_code == 200
        pdata = r_prev.json()
        assert pdata["count"] == 1
        assert pdata["rows"][0]["pct_used"] == 48.0

        # Preview SQLi rejection -> 400
        r_bad = tc.post(
            "/api/v1/report-builder/preview",
            headers={"Authorization": f"Bearer {tok_read}"},
            json={"base_entity": "assets; DROP TABLE assets;--"},
        )
        assert r_bad.status_code == 400

        # Read-only token cannot POST saved report -> 403
        r_forbid = tc.post(
            "/api/v1/report-builder/saved",
            headers={"Authorization": f"Bearer {tok_read}"},
            json={"name": "Nope", "base_entity": "assets", "visibility": "org"},
        )
        assert r_forbid.status_code == 403

        # Create saved report with reports:write -> 201
        r_create = tc.post(
            "/api/v1/report-builder/saved",
            headers={"Authorization": f"Bearer {tok_rw}"},
            json={
                "name": "API Saved Assets",
                "description": "Created via API",
                "base_entity": "assets",
                "columns": ["assets.id", "assets.name"],
                "visibility": "org",
            },
        )
        assert r_create.status_code == 201
        rid = r_create.json()["id"]

        # List & Get in Org 1
        r_list = tc.get("/api/v1/report-builder/saved", headers={"Authorization": f"Bearer {tok_read}"})
        assert r_list.status_code == 200
        assert any(item["id"] == rid for item in r_list.json()["items"])

        r_get = tc.get(f"/api/v1/report-builder/saved/{rid}", headers={"Authorization": f"Bearer {tok_read}"})
        assert r_get.status_code == 200
        assert r_get.json()["name"] == "API Saved Assets"

        # Cross-tenant Org 2 token cannot see or delete Org 1 report -> 404
        assert tc.get(f"/api/v1/report-builder/saved/{rid}", headers={"Authorization": f"Bearer {tok_org2}"}).status_code == 404
        assert tc.delete(f"/api/v1/report-builder/saved/{rid}", headers={"Authorization": f"Bearer {tok_org2}"}).status_code == 404

        # Owner token deletes cleanly -> 200
        r_del = tc.delete(f"/api/v1/report-builder/saved/{rid}", headers={"Authorization": f"Bearer {tok_rw}"})
        assert r_del.status_code == 200
        assert r_del.json() == {"deleted": True, "id": rid}

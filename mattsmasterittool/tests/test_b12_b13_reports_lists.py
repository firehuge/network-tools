"""B-12 + B-13: Unified Report Registry, Export Bar (CSV/XLSX/PDF/JSON + formula guard),
upgraded PDF template, Shared Server-Side List Query Grammar, RBAC & multi-tenant isolation.
Uses RFC 5737 test IPs and fictional names only; isolated temporary SQLite DB."""
from __future__ import annotations

import csv
import datetime as dt
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile

import openpyxl
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


@pytest.fixture(scope="module")
def env_ctx():
    tmp = tempfile.mkdtemp(prefix="mmit_b12_b13_")
    os.environ["ITOPS_DB"] = os.path.join(tmp, "test.db")
    os.environ["DATA_DIR"] = tmp
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        os.environ[k] = "0"

    from fastapi.testclient import TestClient
    from app.main import app, _EXPORT_HITS
    from app.db import ex, q, hashpw, now
    from app import reportreg, exports, reportview
    from app.p4 import licenses as lic_mod, poam as poam_mod, people as ppl_mod

    with TestClient(app) as plat:
        # Ensure module schemas/migrations exist
        lic_mod.migrate()
        poam_mod.migrate()
        reportview.init6()
        reportreg.sync_legacy()

        pw = "TestPass-B12B13!99"
        # Create two tenants: Org Alpha (id A) and Org Beta (id B)
        org_a = ex("INSERT INTO orgs(name, ts) VALUES(?,?)", ("Org Alpha", now()))
        org_b = ex("INSERT INTO orgs(name, ts) VALUES(?,?)", ("Org Beta", now()))

        # Users: platform admin, tenant A user, tenant B user, auditor (tenant A), network-only user
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,1)",
           ("b12_admin", hashpw(pw), "Platform Admin", "admin@example.invalid", "Admin,ISSO,Finance,Server,PM,HR"))
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
           ("b12_alpha", hashpw(pw), "Alpha Ops", "alpha@example.invalid", "Server,ISSO,Finance,PM,HR"))
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
           ("b12_beta", hashpw(pw), "Beta Ops", "beta@example.invalid", "Server,ISSO,Finance,PM,HR"))
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
           ("b12_auditor", hashpw(pw), "Alpha Auditor", "auditor@example.invalid", "Auditor"))
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,0)",
           ("b12_net", hashpw(pw), "Net Only", "net@example.invalid", "Network"))

        for un, oid, role in (
            ("b12_alpha", org_a, "tenant_admin"),
            ("b12_auditor", org_a, "auditor"),
            ("b12_net", org_a, "operator"),
            ("b12_beta", org_b, "tenant_admin"),
        ):
            ex("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (un, oid, role))

        # Seed assets for Org Alpha (including formula-injection payloads) and Org Beta
        alpha_assets = [
            ("alpha-web-01", "Server", "Dell", "R650", "192.0.2.10", "DC1", "Server", "2028-06-30", 4500.0, "up", org_a),
            ("alpha-db-02", "Server", "HPE", "DL380", "192.0.2.11", "DC1", "Server", "2027-01-15", 8200.0, "up", org_a),
            ("alpha-fw-01", "Firewall", "NetVendor", "FW-100", "192.0.2.12", "DC2", "Network", "2029-12-31", 3100.0, "warn", org_a),
            ("=CMD|' /C calc'!A0", "Server", "FormulaTest", "M1", "192.0.2.21", "Lab", "Server", "2028-01-01", 100.0, "up", org_a),
            ("+1+1", "Server", "FormulaTest", "M2", "192.0.2.22", "Lab", "Server", "2028-01-01", 200.0, "up", org_a),
            ("-2+3", "Server", "FormulaTest", "M3", "192.0.2.23", "Lab", "Server", "2028-01-01", 300.0, "up", org_a),
            ("@SUM(A1)", "Server", "FormulaTest", "M4", "192.0.2.24", "Lab", "Server", "2028-01-01", 400.0, "up", org_a),
            ("\tTAB_INJECT", "Server", "FormulaTest", "M5", "192.0.2.25", "Lab", "Server", "2028-01-01", 500.0, "up", org_a),
            ("\rCR_INJECT", "Server", "FormulaTest", "M6", "192.0.2.26", "Lab", "Server", "2028-01-01", 600.0, "up", org_a),
        ]
        for row in alpha_assets:
            ex("INSERT INTO assets(name,type,vendor,model,ip,site,owner_group,eol_date,cost,status,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)", row)

        ex("INSERT INTO assets(name,type,vendor,model,ip,site,owner_group,eol_date,cost,status,org_id) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
           ("beta-secret-srv-99", "Server", "Supermicro", "X13", "198.51.100.20", "DC9", "Server", "2029-05-01", 9900.0, "up", org_b))

        # Seed POA&M plans for Alpha and Beta
        ex("INSERT INTO poam_plans(org_id, system_name, org_display, isso_username, tech_resource, updated) VALUES(?,?,?,?,?,?)",
           (org_a, "ALPHA-SYS-POAM", "Org Alpha", "b12_alpha", "alice.ops", now()))
        ex("INSERT INTO poam_plans(org_id, system_name, org_display, isso_username, tech_resource, updated) VALUES(?,?,?,?,?,?)",
           (org_b, "BETA-SYS-POAM", "Org Beta", "b12_beta", "bob.ops", now()))

        # Seed licenses (sam_products + sam_entitlements) for Alpha and Beta
        p_a = ex("INSERT INTO sam_products(name, publisher, match_re, metric, org_id) VALUES(?,?,?,?,?)",
                 ("AlphaDB Pro", "ExampleSoft", "^AlphaDB", "device", org_a))
        ex("INSERT INTO sam_entitlements(product_id, qty, unit_cost, org_id) VALUES(?,?,?,?)", (p_a, 25, 120.0, org_a))
        p_b = ex("INSERT INTO sam_products(name, publisher, match_re, metric, org_id) VALUES(?,?,?,?,?)",
                 ("BetaSuite Enterprise", "BetaCorp", "^BetaSuite", "seat", org_b))
        ex("INSERT INTO sam_entitlements(product_id, qty, unit_cost, org_id) VALUES(?,?,?,?)", (p_b, 50, 80.0, org_b))

        # Seed projects for Alpha and Beta
        ex("INSERT INTO projects(name, owner, start, finish, status, description, org_id) VALUES(?,?,?,?,?,?,?)",
           ("ALPHA-MIGRATION-2026", "b12_alpha", "2026-01-15", "2026-12-31", "Active", "Alpha upgrade", org_a))
        ex("INSERT INTO projects(name, owner, start, finish, status, description, org_id) VALUES(?,?,?,?,?,?,?)",
           ("BETA-MIGRATION-2026", "b12_beta", "2026-02-01", "2026-11-30", "Active", "Beta upgrade", org_b))

        # Seed people for Alpha
        ex("INSERT INTO people(org_id, full_name, title, department, work_email, location, status, person_type, created) VALUES(?,?,?,?,?,?,?,?,?)",
           (org_a, "Alex Rivera", "Systems Engineer", "Infrastructure", "alex.rivera@example.invalid", "Chicago", "Active", "Employee", now()))

        def _login(client, username):
            r = client.get("/login")
            m = re.search(r'name="csrf_token" value="([^"]+)"', r.text)
            data = {"username": username, "password": pw}
            if m:
                data["csrf_token"] = m.group(1)
            resp = client.post("/login", data=data, follow_redirects=False)
            assert resp.status_code in (302, 303), f"login failed for {username}: {resp.status_code}"

        _login(plat, "b12_admin")
        alpha = TestClient(app); alpha.__enter__(); _login(alpha, "b12_alpha")
        beta = TestClient(app); beta.__enter__(); _login(beta, "b12_beta")
        auditor = TestClient(app); auditor.__enter__(); _login(auditor, "b12_auditor")
        net = TestClient(app); net.__enter__(); _login(net, "b12_net")
        anon = TestClient(app); anon.__enter__()

        yield {
            "tmp": tmp,
            "plat": plat,
            "alpha": alpha,
            "beta": beta,
            "auditor": auditor,
            "net": net,
            "anon": anon,
            "org_a": org_a,
            "org_b": org_b,
            "export_hits": _EXPORT_HITS,
        }

        for cl in (alpha, beta, auditor, net, anon):
            cl.__exit__(None, None, None)
    shutil.rmtree(tmp, ignore_errors=True)


def _clear_rate_limit(env_ctx):
    env_ctx["export_hits"].clear()


# ==================== 1. UNIFIED REPORT REGISTRY ====================

def test_report_registry_covers_core_reports(env_ctx):
    from app import reportreg
    reportreg.sync_legacy()
    required = {
        "assets", "vulnerabilities", "findings", "poam", "alerts",
        "licenses", "contracts", "people", "projects", "tickets",
        "changes", "compliance", "audit",
    }
    missing = required - set(reportreg.REGISTRY.keys())
    assert not missing, f"Missing core reports in registry: {missing}"
    assert reportreg.CATEGORIES == tuple(sorted(reportreg.CATEGORIES))
    for key in required:
        d = reportreg.get(key)
        assert d.category in reportreg.CATEGORIES


def test_report_registry_rejects_secret_columns(env_ctx):
    from app import reportreg
    from app.listquery import Col
    for bad_col in ("password", "api_key", "secret_token", "private_key", "psk", "snmp_community"):
        with pytest.raises(ValueError):
            reportreg._check(reportreg.ReportDef(
                key="bad_secret_test", title="Bad", category="Security",
                cols=(Col("id", "ID", "int"), Col(bad_col, "Oops")),
                base_sql="SELECT 1",
            ))


def test_reports_catalogue_search_and_category(env_ctx):
    r = env_ctx["plat"].get("/reports")
    assert r.status_code == 200
    assert "Software licenses" in r.text
    assert "People directory" in r.text
    assert "Audit log" in r.text

    r_fin = env_ctx["plat"].get("/reports?cat=Finance")
    assert r_fin.status_code == 200
    assert "Software licenses" in r_fin.text

    r_q = env_ctx["plat"].get("/reports?rq=800-53:CA-5")
    assert r_q.status_code == 200
    assert "poam" in r_q.text.lower()


# ==================== 2. UNIFIED EXPORT BAR & LIVE FORMATS ====================

@pytest.mark.parametrize("path,key", [
    ("/assets", "assets"),
    ("/poam", "poam"),
    ("/projects", "projects"),
    ("/licenses", "licenses"),
    ("/people", "people"),
    ("/alerts", "alerts"),
])
def test_migrated_lists_render_export_bar(env_ctx, path, key):
    r = env_ctx["plat"].get(path)
    assert r.status_code == 200
    assert f"/export/{key}?fmt=csv" in r.text
    assert f"/export/{key}?fmt=xlsx" in r.text
    assert f"/export/{key}?fmt=pdf" in r.text
    assert f"/export/{key}?fmt=json" in r.text
    # Zero internal B-nn / E-nn / RS-nnn IDs in visible page text
    assert not re.search(r"\b(?:B-12|B-13|E-0\d|RS-\d{2,3})\b", r.text)


def test_live_exports_csv_xlsx_json_pdf_and_headers(env_ctx):
    _clear_rate_limit(env_ctx)
    cl = env_ctx["plat"]

    # CSV
    r_csv = cl.get("/export/assets?fmt=csv&f_type=Server")
    assert r_csv.status_code == 200
    assert r_csv.headers.get("x-export-sha256")
    assert int(r_csv.headers.get("x-export-rows", "0")) >= 2
    assert "attachment; filename=assets_" in r_csv.headers.get("content-disposition", "")
    assert r_csv.content.startswith(b"\xef\xbb\xbf")  # UTF-8 BOM enabled by default
    csv_text = r_csv.content.decode("utf-8-sig")
    assert "alpha-web-01" in csv_text
    assert "alpha-fw-01" not in csv_text

    # JSON
    r_json = cl.get("/export/assets?fmt=json&f_type=Server")
    assert r_json.status_code == 200
    doc = r_json.json()
    for field in ("report", "title", "generated_utc", "mmit_version", "filters", "columns", "rows", "count", "truncated"):
        assert field in doc
    assert doc["report"] == "assets"
    assert doc["count"] == len(doc["rows"])
    assert doc["count"] == int(r_csv.headers["x-export-rows"])

    # XLSX
    r_xlsx = cl.get("/export/assets?fmt=xlsx&f_type=Server")
    assert r_xlsx.status_code == 200
    wb = openpyxl.load_workbook(io.BytesIO(r_xlsx.content))
    assert "About" in wb.sheetnames
    about_vals = [row[0] for row in wb["About"].iter_rows(values_only=True)]
    assert "MMIT version" in about_vals and "Filters" in about_vals and "Rows" in about_vals

    # PDF
    r_pdf = cl.get("/export/assets?fmt=pdf&f_type=Server")
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF-")
    assert len(r_pdf.content) > 1000


# ==================== 3. CSV & XLSX FORMULA-INJECTION PROTECTION ====================

def test_csv_and_xlsx_formula_injection_neutralized(env_ctx):
    _clear_rate_limit(env_ctx)
    cl = env_ctx["plat"]
    payloads = ["=CMD|' /C calc'!A0", "+1+1", "-2+3", "@SUM(A1)", "\tTAB_INJECT", "\rCR_INJECT"]

    # CSV verification
    r_csv = cl.get("/export/assets?fmt=csv&f_vendor=FormulaTest")
    assert r_csv.status_code == 200
    rows = list(csv.reader(io.StringIO(r_csv.content.decode("utf-8-sig"))))
    name_idx = rows[0].index("name")
    csv_names = [row[name_idx] for row in rows[1:]]
    assert len(csv_names) == len(payloads)
    for p in payloads:
        assert "'" + p in csv_names, f"CSV did not neutralize formula payload {p!r}: got {csv_names}"

    # XLSX verification
    r_xlsx = cl.get("/export/assets?fmt=xlsx&f_vendor=FormulaTest")
    assert r_xlsx.status_code == 200
    wb = openpyxl.load_workbook(io.BytesIO(r_xlsx.content), data_only=False)
    ws = wb.active
    headers = [c.value for c in ws[1]]
    col_idx = headers.index("name") + 1
    xlsx_vals = []
    for row_idx in range(2, ws.max_row + 1):
        cell = ws.cell(row=row_idx, column=col_idx)
        assert cell.data_type == "s", f"XLSX cell {cell.value!r} has non-string data_type {cell.data_type!r}"
        assert not str(cell.value).startswith("="), f"XLSX cell kept live formula: {cell.value!r}"
        xlsx_vals.append(cell.value)
    for p in payloads:
        assert "'" + p in xlsx_vals, f"XLSX did not neutralize formula payload {p!r}: got {xlsx_vals}"


# ==================== 4. PDF TEMPLATE VERIFICATION ====================

def _pdf_text(pdf_bytes: bytes) -> str:
    # Prefer pdftotext (poppler-utils) if installed, else fallback to pypdf
    if shutil.which("pdftotext"):
        p = subprocess.run(["pdftotext", "-", "-"], input=pdf_bytes, capture_output=True, check=True)
        return p.stdout.decode("utf-8", errors="replace")
    import pypdf
    reader = pypdf.PdfReader(io.BytesIO(pdf_bytes))
    return "\n".join((pg.extract_text() or "") for pg in reader.pages)


def test_pdf_template_header_footer_filters_marking_tz_version_digest(env_ctx):
    _clear_rate_limit(env_ctx)
    from app.db import ex
    from app import meta as app_meta

    ex("INSERT OR REPLACE INTO settings(k,v) VALUES('report_marking', ?)", ("CUI // INTERNAL TEST",))
    cl = env_ctx["plat"]

    r_csv = cl.get("/export/assets?fmt=csv&f_type=Server&q=alpha-web")
    r_pdf = cl.get("/export/assets?fmt=pdf&f_type=Server&q=alpha-web")
    assert r_pdf.status_code == 200
    assert r_pdf.content.startswith(b"%PDF-")

    txt = _pdf_text(r_pdf.content)
    assert "Page 1 of 1" in txt
    assert "CUI // INTERNAL TEST" in txt
    assert "Filters:" in txt
    assert app_meta.APP_VERSION in txt
    assert "MMIT" in txt
    assert "Generated by" in txt
    assert "Digest of the data rows" in txt
    # Digest matches SHA-256 of CSV without BOM
    csv_no_bom = r_csv.content.decode("utf-8-sig")
    expected_digest = hashlib.sha256(csv_no_bom.encode()).hexdigest()[:16]
    assert expected_digest in txt

    # Empty result PDF still renders cleanly
    r_empty = cl.get("/export/assets?fmt=pdf&q=definitely_no_such_asset_xyz999")
    assert r_empty.status_code == 200
    assert r_empty.content.startswith(b"%PDF-")
    assert "No rows match." in _pdf_text(r_empty.content)


# ==================== 5. SHARED SERVER-SIDE LIST QUERY GRAMMAR ====================

def test_listquery_grammar_operators_sort_sqli_and_parity():
    from app import listquery as lq

    cols = [
        lq.Col("id", "ID", "int"),
        lq.Col("name", "Name", "text"),
        lq.Col("owner", "Owner", "text"),
        lq.Col("cost", "Cost", "money"),
        lq.Col("due", "Due", "date"),
        lq.Col("status", "Status", "enum", values=("Open", "Closed")),
    ]
    rows = [
        {"id": 1, "name": "Web Alpha", "owner": "alice", "cost": 1500.0, "due": "2026-12-20", "status": "Open"},
        {"id": 2, "name": "DB Beta", "owner": "bob", "cost": 5000.0, "due": "2026-12-10", "status": "Closed"},
        {"id": 3, "name": "Web Gamma 100%", "owner": "alice", "cost": 3000.0, "due": None, "status": "Open"},
        {"id": 4, "name": "Cache_Delta", "owner": "carol", "cost": 2500.0, "due": "2027-01-05", "status": "Open"},
    ]
    today = dt.date(2026, 12, 20)

    # Set up in-memory SQLite table for SQL vs Python parity
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.execute("CREATE TABLE t(id INT, name TEXT, owner TEXT, cost REAL, due TEXT, status TEXT)")
    con.executemany("INSERT INTO t VALUES(?,?,?,?,?,?)", [(r["id"], r["name"], r["owner"], r["cost"], r["due"], r["status"]) for r in rows])

    cases = [
        {"q": 'Web -Gamma'},
        {"q": '"Web Alpha"'},
        {"f_owner": ":me"},
        {"f_cost": "2000..4000"},
        {"f_cost": ">=3000"},
        {"f_due": ":null"},
        {"f_due": ":notnull"},
        {"f_due": ":-14d..:today"},
        {"f_due": "<=:+30d"},
        {"f_status": "Open|Closed", "sort": "status,-cost,name"},
        {"f_name": "~100%"},          # % wildcard escaped
        {"f_name": "~Cache_Delta"},   # _ wildcard escaped
        {"q": "'; DROP TABLE t;--"},  # SQLi inert
        {"f_name": "1) OR (1=1"},     # SQLi inert
        {"sort": "id", "dir": "desc", "per": "50", "page": "1"},
        {"f_unknown_col": "hack", "sort": "bad_col,-id"},
    ]
    for params in cases:
        qy = lq.parse(params, cols, default_sort="id", default_dir="asc", me="alice", today=today)
        sql, args = lq.to_sql(qy, "SELECT * FROM t", [], cols, paged=False)
        sql_ids = [r["id"] for r in con.execute(sql, args).fetchall()]
        py_ids = [r["id"] for r in lq.apply_py(qy, rows, cols)]
        assert sql_ids == py_ids, f"SQL/Python parity mismatch for {params}: sql={sql_ids} py={py_ids}"
        # URL round-trip
        rt = lq.url(qy)
        assert isinstance(rt, str)
    con.close()


def test_export_rejects_invalid_filter_column_with_400(env_ctx):
    _clear_rate_limit(env_ctx)
    r = env_ctx["plat"].get("/export/assets?fmt=csv&f_nonexistent_col=foo")
    assert r.status_code == 400


def test_saved_view_roundtrip_and_idempotent_migration(env_ctx):
    _clear_rate_limit(env_ctx)
    from app import reportview
    from app.db import q

    # Idempotent migration from report_views -> saved_views
    reportview.migrate_to_saved_views()
    n1 = q("SELECT COUNT(*) n FROM saved_views WHERE page LIKE 'report:%'", one=True)["n"]
    assert n1 > 0
    copied_second = reportview.migrate_to_saved_views()
    n2 = q("SELECT COUNT(*) n FROM saved_views WHERE page LIKE 'report:%'", one=True)["n"]
    assert copied_second == 0 and n1 == n2

    # Save a view on /assets and reload it via /views/save + ?view=
    cl = env_ctx["plat"]
    h = cl.get("/assets?f_type=Server").text
    m = re.search(r'name="csrf_token" value="([^"]+)"', h)
    csrf = m.group(1) if m else ""
    r_save = cl.post("/views/save", data={
        "page": "/assets", "name": "Servers Only B13", "query": "f_type=Server", "shared": "0", "csrf_token": csrf,
    }, follow_redirects=False)
    assert r_save.status_code in (302, 303)
    sv = q("SELECT id, query FROM saved_views WHERE page='/assets' AND name='Servers Only B13'", one=True)
    assert sv and "f_type=Server" in sv["query"]

    r_exp1 = cl.get("/export/assets?fmt=json&f_type=Server").json()
    r_exp2 = cl.get(f"/export/assets?fmt=json&{sv['query']}").json()
    assert r_exp1["count"] == r_exp2["count"]


# ==================== 6. MULTI-TENANT ISOLATION, RBAC & RATE LIMIT ====================

def test_multitenant_isolation_across_exports_and_lists(env_ctx):
    _clear_rate_limit(env_ctx)
    alpha = env_ctx["alpha"]
    beta = env_ctx["beta"]

    # Assets export & API: Beta must NEVER see Alpha's assets; Alpha must NEVER see Beta's
    b_assets = beta.get("/export/assets?fmt=csv").text
    assert "beta-secret-srv-99" in b_assets
    assert "alpha-web-01" not in b_assets

    a_assets = alpha.get("/api/assets").json()
    a_names = {r.get("name") for r in a_assets}
    assert "alpha-web-01" in a_names
    assert "beta-secret-srv-99" not in a_names

    # POA&M list & export tenant isolation
    b_poam_html = beta.get("/poam").text
    assert "BETA-SYS-POAM" in b_poam_html
    assert "ALPHA-SYS-POAM" not in b_poam_html

    # Licenses export tenant isolation
    b_lic = beta.get("/export/licenses?fmt=csv").text
    assert "BetaSuite Enterprise" in b_lic
    assert "AlphaDB Pro" not in b_lic

    # Projects list & export tenant isolation
    b_proj = beta.get("/projects").text
    assert "BETA-MIGRATION-2026" in b_proj
    assert "ALPHA-MIGRATION-2026" not in b_proj


def test_rbac_audit_admin_only_groups_unauth_and_rate_limit(env_ctx):
    _clear_rate_limit(env_ctx)
    # Audit log is platform-admin only on BOTH /export/audit and /api/audit
    assert env_ctx["plat"].get("/export/audit?fmt=csv").status_code == 200
    assert env_ctx["plat"].get("/api/audit").status_code == 200
    assert env_ctx["alpha"].get("/export/audit?fmt=csv").status_code == 403
    assert env_ctx["alpha"].get("/api/audit").status_code == 403

    # Report with groups=("ISSO",) blocks non-ISSO user
    from app import reportreg
    reportreg.register(reportreg.ReportDef(
        key="isso_only_test", title="ISSO Only Test", category="Security",
        groups=("ISSO",), fn=lambda ctx: [{"item": "ok"}],
    ))
    assert env_ctx["alpha"].get("/export/isso_only_test?fmt=csv").status_code == 200
    assert env_ctx["net"].get("/export/isso_only_test?fmt=csv").status_code == 403
    assert env_ctx["net"].get("/api/isso_only_test").status_code == 403

    # Unauthenticated access redirected
    r_unauth = env_ctx["anon"].get("/export/assets?fmt=csv", follow_redirects=False)
    assert r_unauth.status_code in (302, 303, 401)

    # Rate limit: 11th rapid export within 60s returns 429
    _clear_rate_limit(env_ctx)
    codes = [env_ctx["beta"].get("/export/assets?fmt=csv").status_code for _ in range(11)]
    assert codes[:10] == [200] * 10
    assert codes[10] == 429

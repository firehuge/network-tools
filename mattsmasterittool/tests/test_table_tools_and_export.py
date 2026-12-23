"""Tests for universal client-side table filter/sort/CSV export and Custom Report Builder edit/export."""
from __future__ import annotations
import os
import re
import shutil
import tempfile
from pathlib import Path
from fastapi.testclient import TestClient


def test_mmit_js_has_table_tools_and_formula_safe_csv():
    js = Path("app/static/mmit.js").read_text()
    assert "window.mmitExportTableCsv" in js
    assert "Filter columns" in js
    assert "Export CSV" in js
    assert "aria-sort" in js
    # Formula-injection neutralization guard (=, +, -, @, \t, \r)
    assert "/^[=+\\-@\\t\\r]/.test(s)" in js
    css = Path("app/static/mmit.css").read_text()
    assert ".tbl-tools{" in css
    assert "th.mmit-sort" in css


def test_report_builder_page_and_static_assets_served():
    tmp = tempfile.mkdtemp(prefix="mmit-tbltools-")
    db_path = os.path.join(tmp, "tbl.db")
    old = {k: os.environ.get(k) for k in ("MMIT_DATA_DIR", "MMIT_DB", "ITOPS_DB", "MMIT_SECRET_KEY")}
    os.environ["MMIT_DATA_DIR"] = tmp
    os.environ["MMIT_DB"] = db_path
    os.environ["ITOPS_DB"] = db_path
    os.environ["MMIT_SECRET_KEY"] = "tbl-tools-test-secret-key-0123456789"
    try:
        from app import main as M, db as DB
        with TestClient(M.app) as cli:
            with DB.conn() as c:
                c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(1, 'Table Corp')")
                c.execute(
                    "INSERT OR REPLACE INTO users(username, pw_hash, name, email, platform_admin, active, must_change_pw) "
                    "VALUES(?, ?, 'Tbl Admin', 't@example.com', 1, 1, 0)",
                    ("tbladmin", M.hashpw("TblAdmin!2026#9")),
                )
            r0 = cli.get("/login")
            tok = (re.search(r'name="csrf"\s+value="([^"]+)"', r0.text) or re.search(r'name="csrf_token"\s+value="([^"]+)"', r0.text)).group(1)
            cli.post("/login", data={"csrf": tok, "csrf_token": tok, "username": "tbladmin", "password": "TblAdmin!2026#9"}, follow_redirects=False)

            r_js = cli.get("/static/mmit.js")
            assert r_js.status_code == 200 and "mmitExportTableCsv" in r_js.text

            r_rb = cli.get("/reports/builder")
            assert r_rb.status_code == 200

            for path in ("/certs", "/business/opportunity-radar", "/integrations/mcp", "/agent-telemetry", "/vendors"):
                r = cli.get(path)
                assert r.status_code == 200, f"{path} -> {r.status_code}"
                assert "/static/mmit.js" in r.text
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

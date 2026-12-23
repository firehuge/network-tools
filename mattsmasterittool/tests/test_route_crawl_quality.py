"""Multi-role route crawl, empty-state, and N+1 SQL performance regression tests."""
from __future__ import annotations
import datetime as dt
import os
import re
import sqlite3
import shutil
import tempfile
import time
import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def perf_env():
    tmp = tempfile.mkdtemp(prefix="mmit-crawl-test-")
    db_path = os.path.join(tmp, "crawl.db")
    old_env = {k: os.environ.get(k) for k in ("MMIT_DATA_DIR", "MMIT_DB", "ITOPS_DB", "MMIT_SECRET_KEY")}
    os.environ["MMIT_DATA_DIR"] = tmp
    os.environ["MMIT_DB"] = db_path
    os.environ["ITOPS_DB"] = db_path
    os.environ["MMIT_SECRET_KEY"] = "crawl-test-secret-key-0123456789abcdef"

    from app import main as M, db as DB, nav_registry as NR
    from app.p4 import oncall as OC, ntp as NTP

    with TestClient(M.app, raise_server_exceptions=False) as client:
        with DB.conn() as c:
            c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(1, 'Acme Enterprise')")
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, platform_admin, active, must_change_pw) "
                "VALUES(?, ?, 'Crawl Admin', 'admin@example.com', 1, 1, 0)",
                ("crawladmin", M.hashpw("CrawlAdmin!2026#9")),
            )
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, platform_admin, active, must_change_pw) "
                "VALUES(?, ?, 'Crawl Auditor', 'auditor@example.com', 0, 1, 0)",
                ("crawlauditor", M.hashpw("CrawlAudit!2026#9")),
            )
            c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(1, 'crawlauditor', 'Auditor')")
            # Seed 3 on-call schedules + an active override to exercise N+1 guard
            for i in range(1, 4):
                c.execute(
                    "INSERT INTO oncall_schedules(name, group_name, rotation, handoff, start_date, members, who, org_id) "
                    "VALUES(?, 'Ops', 'weekly', '09:00', '2026-01-05', 'crawladmin,crawlauditor', 'crawladmin', 1)",
                    (f"Schedule {i}",),
                )
            sid1 = c.execute("SELECT id FROM oncall_schedules ORDER BY id LIMIT 1").fetchone()[0]
            t_start = (dt.datetime.now() - dt.timedelta(hours=1)).replace(microsecond=0).isoformat(sep=" ")
            t_end = (dt.datetime.now() + dt.timedelta(hours=5)).replace(microsecond=0).isoformat(sep=" ")
            c.execute(
                "INSERT INTO oncall_overrides(schedule_id, username, start, end, who, note) VALUES(?, 'crawlauditor', ?, ?, 'crawladmin', 'cover')",
                (sid1, t_start, t_end),
            )
        yield {"client": client, "M": M, "DB": DB, "NR": NR, "OC": OC, "NTP": NTP, "sid1": sid1}

    shutil.rmtree(tmp, ignore_errors=True)
    for k, v in old_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def _login(cli, username, password):
    r0 = cli.get("/login")
    m = re.search(r'name="csrf"\s+value="([^"]+)"', r0.text) or re.search(r'name="csrf_token"\s+value="([^"]+)"', r0.text)
    tok = m.group(1) if m else ""
    r = cli.post("/login", data={"csrf": tok, "csrf_token": tok, "username": username, "password": password}, follow_redirects=False)
    assert r.status_code in (302, 303), f"login failed for {username}: {r.status_code}"


def test_all_registered_nav_pages_admin_no_500_or_404(perf_env):
    cli = perf_env["client"]
    NR = perf_env["NR"]
    _login(cli, "crawladmin", "CrawlAdmin!2026#9")
    bad = []
    for p in NR.PAGES:
        if getattr(p, "kind", None) == "planned":
            continue
        href = p.href.split("?")[0].split("#")[0]
        if not href.startswith("/") or "{" in href or href == "/ai/runs":
            continue
        r = cli.get(href, follow_redirects=False)
        if r.status_code >= 500 or r.status_code == 404 or "Traceback (most recent call last)" in r.text:
            bad.append((r.status_code, href))
    assert not bad, f"Broken registered nav pages for platform_admin: {bad}"


def test_oncall_no_n_plus_1_and_override_accuracy(perf_env):
    cli = perf_env["client"]
    OC = perf_env["OC"]
    sid1 = perf_env["sid1"]
    _login(cli, "crawladmin", "CrawlAdmin!2026#9")

    # Verify timeline() honors active override identically to on_call()
    assert OC.on_call(sid1) == "crawlauditor"
    tl = OC.timeline(sid1, 14)
    assert tl and tl[0]["who"] == "crawlauditor"

    # Count SQL statements on GET /oncall (previously 1,397+ for 2 schedules -> now <60 for 3 schedules)
    sql_count = [0]
    orig_connect = sqlite3.connect
    def traced_connect(*a, **kw):
        conn = orig_connect(*a, **kw)
        conn.set_trace_callback(lambda _s: sql_count.__setitem__(0, sql_count[0] + 1))
        return conn
    sqlite3.connect = traced_connect
    try:
        r = cli.get("/oncall")
    finally:
        sqlite3.connect = orig_connect
    assert r.status_code == 200
    assert sql_count[0] < 80, f"/oncall SQL regression: executed {sql_count[0]} queries (expected < 80)"


def test_crypto_inventory_single_pass_per_table(perf_env):
    cli = perf_env["client"]
    _login(cli, "crawladmin", "CrawlAdmin!2026#9")
    sql_count = [0]
    orig_connect = sqlite3.connect
    def traced_connect(*a, **kw):
        conn = orig_connect(*a, **kw)
        conn.set_trace_callback(lambda _s: sql_count.__setitem__(0, sql_count[0] + 1))
        return conn
    sqlite3.connect = traced_connect
    try:
        r = cli.get("/admin/crypto")
    finally:
        sqlite3.connect = orig_connect
    assert r.status_code == 200
    # Previously ~4,837 queries (1 per text column); single-pass per table stays well under 1,500
    assert sql_count[0] < 1500, f"/admin/crypto SQL regression: executed {sql_count[0]} queries"


def test_health_sntp_probe_is_cached(perf_env, monkeypatch):
    cli = perf_env["client"]
    NTP = perf_env["NTP"]
    _login(cli, "crawladmin", "CrawlAdmin!2026#9")
    calls = [0]
    def fake_sntp(host, timeout=2.0):
        calls[0] += 1
        return {"error": "timed out"}
    monkeypatch.setattr(NTP, "chrony_status", lambda: {"ok": False, "state": "chrony not installed", "sources": []})
    monkeypatch.setattr(NTP, "sntp", fake_sntp)
    NTP._SNTP_CACHE.update(key=None, ts=0.0, val=None)

    r1 = cli.get("/health")
    r2 = cli.get("/health")
    assert r1.status_code == 200 and r2.status_code == 200
    assert calls[0] == 1, f"Expected cached SNTP probe (1 call), got {calls[0]}"


def test_auditor_route_crawl_no_500(perf_env):
    cli = perf_env["client"]
    _login(cli, "crawlauditor", "CrawlAudit!2026#9")
    for href in (
        "/", "/business/opportunity-radar", "/integrations/mcp", "/oncall",
        "/compliance/workspace", "/portfolio", "/assets", "/tickets", "/health",
    ):
        r = cli.get(href, follow_redirects=False)
        assert r.status_code < 500, f"Auditor hit {r.status_code} on {href}"
        assert "Traceback (most recent call last)" not in r.text

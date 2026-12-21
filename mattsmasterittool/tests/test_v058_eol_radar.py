"""Comprehensive test suite for End-of-Life (EoL) & OS/Firmware Lifecycle Risk Radar (0.58.0-beta.1)."""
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
            (org_id, name, cid, db.hashpw(sec), scopes, "eol-test", db.now()),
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


@pytest.fixture(scope="module")
def env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit-v058-eol-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import conmon, eol_radar
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    now_dt = datetime.now(timezone.utc)
    past_eol = (now_dt - timedelta(days=45)).strftime("%Y-%m-%d")
    soon_90_eol = (now_dt + timedelta(days=20)).strftime("%Y-%m-%d")
    soon_180_eol = (now_dt + timedelta(days=135)).strftime("%Y-%m-%d")
    supported_eol = (now_dt + timedelta(days=400)).strftime("%Y-%m-%d")

    multi_catalog = {
        "products": {
            "ubuntu": [
                {"cycle": "20.04", "display_name": "Ubuntu", "releaseDate": "2020-04-23", "eol": past_eol, "lts": True, "latest": "20.04.6"},
                {"cycle": "24.04", "display_name": "Ubuntu", "releaseDate": "2024-04-25", "eol": supported_eol, "lts": True, "latest": "24.04.2"},
            ],
            "pan-os": [
                {"cycle": "10.1", "display_name": "PAN-OS", "releaseDate": "2021-06-01", "eol": soon_90_eol, "lts": False, "latest": "10.1.14"},
            ],
            "rocky-linux": [
                {"cycle": "8", "display_name": "Rocky Linux", "releaseDate": "2021-06-21", "eol": soon_180_eol, "lts": True, "latest": "8.10"},
            ],
            "python": [
                {"cycle": "3.9", "display_name": "Python", "releaseDate": "2020-10-05", "eol": True, "lts": False, "latest": "3.9.21"},
                {"cycle": "3.13", "display_name": "Python", "releaseDate": "2024-10-07", "eol": False, "lts": False, "latest": "3.13.2"},
            ],
        }
    }

    single_fortios = [
        {"cycle": "7.0", "releaseDate": "2021-03-31", "eol": soon_90_eol, "support": past_eol, "lts": False, "latest": "7.0.15"},
    ]

    with db.conn() as c:
        eol_radar._ensure_schema(c)
        conmon._ensure_action_loop_schema(c)
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(901, 'EoL Alpha Org')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(902, 'EoL Beta Org')")

        for uname, pw, groups, is_plat, auditor, oid, mrole in (
            ("eol_admin", "AdminPass!12345", "ISSO", 0, 0, 901, "tenant_admin"),
            ("eol_server", "ServerPass!12345", "Server", 0, 0, 901, "tenant_admin"),
            ("eol_pm", "PmPass!12345", "Help Desk", 0, 0, 901, "readonly"),
        ):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',?,0,?,1)",
                (uname, db.hashpw(pw), uname, f"{uname}@example.test", groups, is_plat, auditor),
            )
            c.execute("DELETE FROM org_members WHERE username=?", (uname,))
            c.execute(
                "INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(?,?,?)",
                (oid, uname, mrole),
            )

        # Org 1 assets:
        # 1) Critical Ubuntu 20.04.6 LTS -> already_eol (P0-EoL, critical)
        # 2) Firewall PAN-OS 10.1.14 -> eol_90d (P1-90d, high)
        # 3) Server Rocky Linux 8.10 -> eol_180d (P2-180d, medium)
        # 4) Formula-injection asset name running Ubuntu 24.04.1 LTS -> supported (P3-Supported)
        c.execute(
            "INSERT INTO assets(name, type, vendor, model, os_version, ip, site, criticality, org_id) VALUES(?,?,?,?,?,?,?,?,?)",
            ("core-db-01", "Server", "Canonical", "VM", "Ubuntu 20.04.6 LTS", "192.0.2.10", "DC1", "critical", 901),
        )
        aid_ubuntu_old = c.execute("SELECT last_insert_rowid()").fetchone()[0]

        c.execute(
            "INSERT INTO assets(name, type, vendor, model, os_version, ip, site, criticality, org_id) VALUES(?,?,?,?,?,?,?,?,?)",
            ("edge-fw-01", "Firewall", "Palo Alto", "PA-440", "PAN-OS 10.1.14", "192.0.2.11", "DC1", "high", 901),
        )
        aid_panos = c.execute("SELECT last_insert_rowid()").fetchone()[0]

        c.execute(
            "INSERT INTO assets(name, type, vendor, model, os_version, ip, site, criticality, org_id) VALUES(?,?,?,?,?,?,?,?,?)",
            ("app-srv-02", "Server", "Rocky", "VM", "Rocky Linux 8.10", "192.0.2.12", "DC1", "medium", 901),
        )
        aid_rocky = c.execute("SELECT last_insert_rowid()").fetchone()[0]

        c.execute(
            "INSERT INTO assets(name, type, vendor, model, os_version, ip, site, criticality, org_id) VALUES(?,?,?,?,?,?,?,?,?)",
            ("=CMD|'/C calc'!A0", "Server", "Canonical", "VM", "Ubuntu 24.04.1 LTS", "192.0.2.13", "DC1", "low", 901),
        )
        aid_formula = c.execute("SELECT last_insert_rowid()").fetchone()[0]

        # Org 2 asset (must NEVER leak to Org 1)
        c.execute(
            "INSERT INTO assets(name, type, vendor, model, os_version, ip, site, criticality, org_id) VALUES(?,?,?,?,?,?,?,?,?)",
            ("beta-fw-99", "Firewall", "Fortinet", "FG-60F", "FortiOS 7.0.15", "198.51.100.20", "DC2", "critical", 902),
        )
        aid_org2 = c.execute("SELECT last_insert_rowid()").fetchone()[0]

        # Org 1 SBOM doc + components (Python 3.9.18 -> already_eol via eol:true, Python 3.13.1 -> supported via eol:false)
        sbom_cols = {str(r[1]) for r in c.execute("PRAGMA table_info(sbom_docs)").fetchall()}
        if "org_id" not in sbom_cols:
            c.execute("ALTER TABLE sbom_docs ADD COLUMN org_id INTEGER DEFAULT 1")
        c.execute(
            "INSERT INTO sbom_docs(product, version, vendor_id, fmt, uploaded, who, org_id) VALUES(?,?,?,?,?,?,?)",
            ("BillingPortal", "2.1.0", None, "cyclonedx", db.now(), "eol_admin", 901),
        )
        doc1 = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO sbom_comps(doc_id, name, version, purl, ecosystem, license, vulns) VALUES(?,?,?,?,?,?,?)",
            (doc1, "Python", "3.9.18", "pkg:generic/python@3.9.18", "generic", "PSF-2.0", "[]"),
        )
        c.execute(
            "INSERT INTO sbom_comps(doc_id, name, version, purl, ecosystem, license, vulns) VALUES(?,?,?,?,?,?,?)",
            (doc1, "Python", "3.13.1", "pkg:generic/python@3.13.1", "generic", "PSF-2.0", "[]"),
        )

        # Org 2 SBOM doc
        c.execute(
            "INSERT INTO sbom_docs(product, version, vendor_id, fmt, uploaded, who, org_id) VALUES(?,?,?,?,?,?,?)",
            ("BetaApp", "1.0.0", None, "cyclonedx", db.now(), "eol_admin", 902),
        )
        doc2 = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO sbom_comps(doc_id, name, version, purl, ecosystem, license, vulns) VALUES(?,?,?,?,?,?,?)",
            (doc2, "Python", "3.9.18", "pkg:generic/python@3.9.18", "generic", "PSF-2.0", "[]"),
        )

    tok_org1 = _make_token(client, db, "eol-org1", 901, "assets:read")
    tok_org2 = _make_token(client, db, "eol-org2", 902, "assets:read")
    tok_no_scope = _make_token(client, db, "eol-noscope", 901, "tickets:read")

    yield SimpleNamespace(
        app=main_mod.app,
        client=client,
        db=db,
        eol_radar=eol_radar,
        conmon=conmon,
        now_dt=now_dt,
        past_eol=past_eol,
        soon_90_eol=soon_90_eol,
        soon_180_eol=soon_180_eol,
        supported_eol=supported_eol,
        multi_catalog=multi_catalog,
        single_fortios=single_fortios,
        aid_ubuntu_old=aid_ubuntu_old,
        aid_panos=aid_panos,
        aid_rocky=aid_rocky,
        aid_formula=aid_formula,
        aid_org2=aid_org2,
        tok_org1=tok_org1,
        tok_org2=tok_org2,
        tok_no_scope=tok_no_scope,
    )
    client.__exit__(None, None, None)


def test_offline_manual_upload_formats_idempotency_and_caps(env):
    admin_cl = _login_client(env.app, "eol_admin", "AdminPass!12345")
    r_page = admin_cl.get("/assets/eol-radar")
    assert r_page.status_code == 200
    csrf = _extract_csrf(r_page.text)
    assert csrf

    # 1. Multi-product JSON upload
    raw_multi = json.dumps(env.multi_catalog).encode("utf-8")
    expected_sha = hashlib.sha256(raw_multi).hexdigest()
    r_up = admin_cl.post(
        "/assets/eol-radar/import",
        data={"csrf_token": csrf},
        files={"file": ("eol-catalog.json", raw_multi, "application/json")},
        follow_redirects=False,
    )
    assert r_up.status_code in (302, 303), r_up.text

    with env.db.conn() as c:
        cnt1 = c.execute("SELECT COUNT(*) FROM eol_catalog_entries").fetchone()[0]
        assert cnt1 == 6
        run = c.execute("SELECT source, product_count, entry_count, sha256 FROM eol_import_runs WHERE org_id=901 ORDER BY id DESC LIMIT 1").fetchone()
        assert run[0] == "manual_upload"
        assert run[1] == 4
        assert run[2] == 6
        assert run[3] == expected_sha

    # 2. Idempotent re-import produces identical row count
    r_up2 = admin_cl.post(
        "/assets/eol-radar/import",
        data={"csrf_token": csrf},
        files={"file": ("eol-catalog.json", raw_multi, "application/json")},
        follow_redirects=False,
    )
    assert r_up2.status_code in (302, 303)
    with env.db.conn() as c:
        cnt2 = c.execute("SELECT COUNT(*) FROM eol_catalog_entries").fetchone()[0]
        assert cnt2 == 6

    # 3. Single-product raw endoflife.date JSON array with product form field
    raw_single = json.dumps(env.single_fortios).encode("utf-8")
    r_single = admin_cl.post(
        "/assets/eol-radar/import",
        data={"csrf_token": csrf, "product": "fortios"},
        files={"file": ("fortios.json", raw_single, "application/json")},
        follow_redirects=False,
    )
    assert r_single.status_code in (302, 303), r_single.text
    with env.db.conn() as c:
        row = c.execute("SELECT category, eol_date, latest_version FROM eol_catalog_entries WHERE product='fortios' AND cycle='7.0'").fetchone()
        assert row is not None
        assert row[0] == "firmware"
        assert row[1] == env.soon_90_eol
        assert row[2] == "7.0.15"

    # 4. Invalid JSON rejected with 400
    r_bad = admin_cl.post(
        "/assets/eol-radar/import",
        data={"csrf_token": csrf},
        files={"file": ("broken.json", b"{not valid json", "application/json")},
        follow_redirects=False,
    )
    assert r_bad.status_code == 400

    # 5. Oversize upload (>10 MiB) rejected with 413
    oversize = b" " * (env.eol_radar.MAX_EOL_UPLOAD_BYTES + 1024)
    r_big = admin_cl.post(
        "/assets/eol-radar/import",
        data={"csrf_token": csrf},
        files={"file": ("huge.json", oversize, "application/json")},
        follow_redirects=False,
    )
    assert r_big.status_code == 413


def test_live_feed_disabled_by_default_and_ssrf_guard(env):
    with env.db.conn() as c:
        cfg = env.eol_radar.get_eol_feed_config(c, 901)
        assert cfg["live_feed_enabled"] is False
        with pytest.raises(Exception) as excinfo:
            env.eol_radar.sync_eol_live_feed(c, 901, actor="eol_admin")
        assert getattr(excinfo.value, "status_code", 0) == 400

    # Reject private IP, HTTP, non-allowlisted host, and bad product slugs
    for bad_url in (
        "https://172.16.0.10/api",
        "http://endoflife.date/api",
        "https://evil.example/api",
        "https://endoflife.date/not-api",
        "https://user:pass@endoflife.date/api",
    ):
        with pytest.raises(ValueError):
            env.eol_radar.validate_eol_feed_base_url(bad_url)

    assert env.eol_radar.validate_eol_feed_base_url("https://endoflife.date/api/") == "https://endoflife.date/api"

    for bad_slug in ("../etc/passwd", "bad slug!", "ubuntu;rm -rf"):
        with pytest.raises(ValueError):
            env.eol_radar.validate_products_csv(bad_slug)


def test_correlation_classification_filtering_and_org_isolation(env):
    with env.db.conn() as c:
        res1 = env.eol_radar.build_eol_radar(c, 901, as_of=env.now_dt)
        res2 = env.eol_radar.build_eol_radar(c, 902, as_of=env.now_dt)

    # Org 1 should match 4 assets + 2 SBOM components = 6 items, and ZERO Org 2 items
    items1 = res1["items"]
    assert len(items1) == 6
    assert all(i["org_id"] == 901 for i in items1)
    assert all(i["asset_name"] != "beta-fw-99" for i in items1)
    assert all(i["asset_name"] != "BetaApp" for i in items1)

    by_name_comp = {(i["asset_name"], i["product"], i["cycle"]): i for i in items1}
    # Already EoL (dated) on critical asset -> P0-EoL, critical
    u20 = by_name_comp[("core-db-01", "ubuntu", "20.04")]
    assert u20["bucket"] == "already_eol"
    assert u20["priority"] == "P0-EoL"
    assert u20["severity"] == "critical"
    assert u20["days_until_eol"] < 0

    # Already EoL (boolean eol: true) on SBOM Python 3.9 -> P0-EoL
    py39 = by_name_comp[("BillingPortal", "python", "3.9")]
    assert py39["bucket"] == "already_eol"
    assert py39["priority"] == "P0-EoL"
    assert py39["source_type"] == "sbom"

    # Expiring <= 90d -> P1-90d, high
    pan = by_name_comp[("edge-fw-01", "pan-os", "10.1")]
    assert pan["bucket"] == "eol_90d"
    assert pan["priority"] == "P1-90d"
    assert pan["severity"] == "high"
    assert 0 <= pan["days_until_eol"] <= 90

    # Expiring <= 180d -> P2-180d, medium
    rocky = by_name_comp[("app-srv-02", "rocky-linux", "8")]
    assert rocky["bucket"] == "eol_180d"
    assert rocky["priority"] == "P2-180d"
    assert rocky["severity"] == "medium"
    assert 91 <= rocky["days_until_eol"] <= 180

    # Supported (dated >180d and boolean eol:false)
    u24 = by_name_comp[("=CMD|'/C calc'!A0", "ubuntu", "24.04")]
    assert u24["bucket"] == "supported"
    assert u24["priority"] == "P3-Supported"
    py313 = by_name_comp[("BillingPortal", "python", "3.13")]
    assert py313["bucket"] == "supported"
    assert py313["priority"] == "P3-Supported"

    # Summary counts
    s1 = res1["summary"]
    assert s1["already_eol_count"] == 2
    assert s1["eol_90d_count"] == 1
    assert s1["eol_180d_count"] == 1
    assert s1["supported_count"] == 2
    assert s1["at_risk_count"] == 4

    # Org 2 isolation: only sees beta-fw-99 (FortiOS 7.0) and BetaApp (Python 3.9)
    items2 = res2["items"]
    assert len(items2) == 2
    assert all(i["org_id"] == 902 for i in items2)
    assert {i["asset_name"] for i in items2} == {"beta-fw-99", "BetaApp"}

    # Filters
    with env.db.conn() as c:
        at_risk = env.eol_radar.build_eol_radar(c, 901, bucket="at_risk", as_of=env.now_dt)["items"]
        assert len(at_risk) == 4
        sbom_only = env.eol_radar.build_eol_radar(c, 901, source_type="sbom", as_of=env.now_dt)["items"]
        assert len(sbom_only) == 2
        pan_only = env.eol_radar.build_eol_radar(c, 901, product="pan-os", as_of=env.now_dt)["items"]
        assert len(pan_only) == 1
        q_only = env.eol_radar.build_eol_radar(c, 901, q_text="rocky", as_of=env.now_dt)["items"]
        assert len(q_only) == 1


def test_poam_promotion_sla_due_dates_and_idempotent_dedupe(env):
    with env.db.conn() as c:
        policy = env.conmon.get_conmon_sla_policy(c, 901)
        assert policy["critical_days"] == 15
        assert policy["high_days"] == 30

        # Bulk promote promotes all unpromoted already_eol + eol_90d (3 items in Org 1)
        r1 = env.eol_radar.promote_eol_findings_to_poam(c, 901, actor="eol_admin", as_of=env.now_dt)
        assert r1["promoted"] == 3
        assert r1["skipped_existing"] == 0

        by_prod = {(i["product"], i["cycle"]): i for i in r1["items"]}
        # already_eol critical -> as_of + 15d
        exp_crit_due = (env.now_dt + timedelta(days=15)).strftime("%Y-%m-%d")
        assert by_prod[("ubuntu", "20.04")]["scheduled_completion"] == exp_crit_due
        # eol_90d (20d away) vs high SLA (30d) -> min(20d, 30d) = soon_90_eol
        assert by_prod[("pan-os", "10.1")]["scheduled_completion"] == env.soon_90_eol

        # Idempotent re-promotion skips all 3
        r2 = env.eol_radar.promote_eol_findings_to_poam(c, 901, actor="eol_admin", as_of=env.now_dt)
        assert r2["promoted"] == 0
        assert r2["skipped_existing"] == 3

        # Audit log recorded
        aud = c.execute(
            "SELECT action FROM audit WHERE action LIKE '%EoL lifecycle finding%' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert aud is not None


def test_ui_rbac_strict_csp_and_exports(env):
    # Authorized roles get 200
    srv_cl = _login_client(env.app, "eol_server", "ServerPass!12345")
    r_ui = srv_cl.get("/assets/eol-radar")
    assert r_ui.status_code == 200
    _assert_strict_csp_and_wcag(r_ui.text)
    assert "core-db-01" in r_ui.text
    assert "beta-fw-99" not in r_ui.text

    # Unauthorized role (PM) gets 403
    pm_cl = _login_client(env.app, "eol_pm", "PmPass!12345")
    assert pm_cl.get("/assets/eol-radar").status_code == 403

    # Formula-safe CSV export escapes '=CMD|...'
    r_csv = srv_cl.get("/assets/eol-radar/export.csv")
    assert r_csv.status_code == 200
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    assert len(rows) == 6
    formula_row = [r for r in rows if "CMD|" in r["asset_name"]][0]
    assert formula_row["asset_name"].startswith("'=CMD|")

    # SHA-256-stamped JSON export verifies canonical digest
    r_json = srv_cl.get("/assets/eol-radar/export.json")
    assert r_json.status_code == 200
    doc = r_json.json()
    assert doc["schema"] == "mmit.assets.eol_radar.v1"
    recorded_sha = doc.pop("sha256")
    canonical = json.dumps(doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    assert hashlib.sha256(canonical).hexdigest() == recorded_sha


def test_rest_api_contract_and_tenant_isolation(env):
    h1 = {"Authorization": f"Bearer {env.tok_org1}"}
    h2 = {"Authorization": f"Bearer {env.tok_org2}"}
    h_bad = {"Authorization": f"Bearer {env.tok_no_scope}"}

    r = env.client.get("/api/v1/assets/eol-radar", headers=h1)
    assert r.status_code == 200, r.text
    assert r.headers.get("X-API-Version") == "1"
    assert r.headers.get("X-Request-Id")
    body = r.json()
    assert "items" in body and "summary" in body
    assert len(body["items"]) == 6
    assert body["summary"]["org_id"] == 901
    assert body["summary"]["already_eol_count"] == 2

    # Filtered API query
    r_flt = env.client.get("/api/v1/assets/eol-radar?bucket=eol_90d&source_type=asset", headers=h1)
    assert r_flt.status_code == 200
    assert len(r_flt.json()["items"]) == 1
    assert r_flt.json()["items"][0]["product"] == "pan-os"

    # Org 2 token only sees Org 2
    r2 = env.client.get("/api/v1/assets/eol-radar", headers=h2)
    assert r2.status_code == 200
    assert len(r2.json()["items"]) == 2
    assert all(i["org_id"] == 902 for i in r2.json()["items"])

    # Cross-org access denied
    r_cross = env.client.get("/api/v1/assets/eol-radar?org_id=902", headers=h1)
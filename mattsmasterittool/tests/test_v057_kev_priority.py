"""Comprehensive test suite for CISA KEV Risk-Based Vulnerability Prioritization (0.57.0-beta.1)."""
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
            (org_id, name, cid, db.hashpw(sec), scopes, "kev-test", db.now()),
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
        tmp = tempfile.mkdtemp(prefix="mmit-v057-kev-")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(shutil.rmtree, tmp, True)

    import app.main as main_mod
    from app import db
    from app.p4 import conmon, kev_priority
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    now_dt = datetime.now(timezone.utc)
    overdue_due = (now_dt - timedelta(days=10)).strftime("%Y-%m-%d")
    due_soon_due = (now_dt + timedelta(days=4)).strftime("%Y-%m-%d")
    urgent_due = (now_dt + timedelta(days=18)).strftime("%Y-%m-%d")
    far_due = (now_dt + timedelta(days=60)).strftime("%Y-%m-%d")

    sample_catalog = {
        "title": "CISA Catalog of Known Exploited Vulnerabilities",
        "catalogVersion": "2026.12.20",
        "dateReleased": "2026-12-20T00:00:00Z",
        "count": 4,
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-10001",
                "vendorProject": "Acme",
                "product": "Edge Gateway",
                "vulnerabilityName": "Acme Edge Gateway RCE",
                "dateAdded": "2026-11-01",
                "shortDescription": "Remote code execution in edge gateway.",
                "requiredAction": "Apply vendor patch immediately per BOD 22-01.",
                "dueDate": overdue_due,
                "knownRansomwareCampaignUse": "Known",
                "notes": "",
            },
            {
                "cveID": "CVE-2026-10002",
                "vendorProject": "BetaSoft",
                "product": "Auth Proxy",
                "vulnerabilityName": "BetaSoft Auth Bypass",
                "dateAdded": "2026-12-10",
                "shortDescription": "Authentication bypass.",
                "requiredAction": "Upgrade to 4.2.1.",
                "dueDate": due_soon_due,
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "",
            },
            {
                "cveID": "CVE-2026-10003",
                "vendorProject": "GammaDB",
                "product": "Core Engine",
                "vulnerabilityName": "GammaDB Privilege Escalation",
                "dateAdded": "2026-12-12",
                "shortDescription": "Privilege escalation.",
                "requiredAction": "Apply December cumulative update.",
                "dueDate": urgent_due,
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "",
            },
            {
                "cveID": "CVE-2026-10004",
                "vendorProject": "DeltaLib",
                "product": "=CMD|'/C calc'!A0",
                "vulnerabilityName": "DeltaLib Formula Payload Test",
                "dateAdded": "2026-12-15",
                "shortDescription": "Low criticality component issue.",
                "requiredAction": "Update library.",
                "dueDate": far_due,
                "knownRansomwareCampaignUse": "Unknown",
                "notes": "",
            },
            {
                "cveID": "NOT-A-VALID-CVE",
                "vendorProject": "Ignored",
                "product": "Invalid",
            },
        ],
    }

    with db.conn() as c:
        kev_priority._ensure_schema(c)
        conmon._ensure_action_loop_schema(c)
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(801, 'KEV Alpha Org')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(802, 'KEV Beta Org')")

        for uname, groups, is_plat, auditor, org_id, mrole in (
            ("kev_isso", "ISSO", 0, 0, 801, "tenant_admin"),
            ("kev_auditor", "Auditor", 0, 1, 801, "readonly"),
            ("kev_helpdesk", "Help Desk", 0, 0, 801, "readonly"),
            ("kev_beta", "Server", 0, 0, 802, "tenant_admin"),
        ):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',?,0,?,1)",
                (uname, db.hashpw("KevPriority#2026!"), uname, f"{uname}@example.test", groups, is_plat, auditor),
            )
            c.execute("DELETE FROM org_members WHERE username=?", (uname,))
            c.execute(
                "INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(?,?,?)",
                (org_id, uname, mrole),
            )

        # Ensure assets table has criticality column if not already migrated
        cols = {r[1] for r in c.execute("PRAGMA table_info(assets)").fetchall()}
        if "criticality" not in cols:
            c.execute("ALTER TABLE assets ADD COLUMN criticality TEXT DEFAULT ''")

        # Seed RFC 5737 assets for Alpha (801) and Beta (802)
        c.execute(
            "INSERT OR REPLACE INTO assets(id, name, ip, type, org_id, status, criticality) "
            "VALUES(80101, 'alpha-edge-01', '192.0.2.21', 'firewall', 801, 'Up', 'critical')"
        )
        c.execute(
            "INSERT OR REPLACE INTO assets(id, name, ip, type, org_id, status, criticality) "
            "VALUES(80102, 'alpha-auth-01', '192.0.2.22', 'server', 801, 'Up', 'high')"
        )
        c.execute(
            "INSERT OR REPLACE INTO assets(id, name, ip, type, org_id, status, criticality) "
            "VALUES(80103, 'alpha-util-01', '192.0.2.23', 'workstation', 801, 'Up', 'low')"
        )
        c.execute(
            "INSERT OR REPLACE INTO assets(id, name, ip, type, org_id, status, criticality) "
            "VALUES(80201, 'beta-core-01', '198.51.100.31', 'server', 802, 'Up', 'critical')"
        )

        # Seed vs_targets + vs_findings for Alpha (801) and Beta (802)
        c.execute("INSERT OR REPLACE INTO vs_targets(id, asset_id, host, enabled) VALUES(8011, 80101, '192.0.2.21', 1)")
        c.execute("INSERT OR REPLACE INTO vs_targets(id, asset_id, host, enabled) VALUES(8012, 80102, '192.0.2.22', 1)")
        c.execute("INSERT OR REPLACE INTO vs_targets(id, asset_id, host, enabled) VALUES(8013, 80103, '192.0.2.23', 1)")
        c.execute("INSERT OR REPLACE INTO vs_targets(id, asset_id, host, enabled) VALUES(8021, 80201, '198.51.100.31', 1)")

        c.execute(
            "INSERT OR REPLACE INTO vs_findings(id, target_id, asset_id, cve, vuln_id, pkg, installed, fixed, cvss, status) "
            "VALUES(801001, 8011, 80101, 'CVE-2026-10001', 'OSV-1', 'edge-gw', '1.0', '1.1', 9.8, 'Open')"
        )
        c.execute(
            "INSERT OR REPLACE INTO vs_findings(id, target_id, asset_id, cve, vuln_id, pkg, installed, fixed, cvss, status) "
            "VALUES(801002, 8012, 80102, 'CVE-2026-10002', 'OSV-2', 'auth-proxy', '4.1', '4.2.1', 8.1, 'Open')"
        )
        c.execute(
            "INSERT OR REPLACE INTO vs_findings(id, target_id, asset_id, cve, vuln_id, pkg, installed, fixed, cvss, status) "
            "VALUES(801003, 8013, 80103, 'CVE-2026-10004', 'OSV-4', 'deltalib', '0.9', '1.0', 5.3, 'Open')"
        )
        # Org 802 finding (must stay isolated from Org 801)
        c.execute(
            "INSERT OR REPLACE INTO vs_findings(id, target_id, asset_id, cve, vuln_id, pkg, installed, fixed, cvss, status) "
            "VALUES(802001, 8021, 80201, 'CVE-2026-10001', 'OSV-1', 'edge-gw', '1.0', '1.1', 9.8, 'Open')"
        )

        # Seed SBOM component for Alpha (801) matching CVE-2026-10003
        c.execute(
            "INSERT OR REPLACE INTO sbom_docs(id, product, version, vendor_id, fmt, uploaded, who, org_id) "
            "VALUES(80150, 'GammaDB Portal', '2.0', NULL, 'cyclonedx', ?, 'kev_isso', 801)",
            (db.now(),),
        )
        c.execute("DELETE FROM sbom_comps WHERE doc_id=80150")
        c.execute(
            "INSERT INTO sbom_comps(doc_id, name, version, purl, ecosystem, license, vulns) "
            "VALUES(80150, 'gammadb-core', '2.0.1', 'pkg:pypi/gammadb-core@2.0.1', 'pypi', 'MIT', ?)",
            (json.dumps(["CVE-2026-10003"]),),
        )

    yield SimpleNamespace(
        app=main_mod.app,
        client=client,
        db=db,
        conmon=conmon,
        kev_priority=kev_priority,
        sample_catalog=sample_catalog,
        overdue_due=overdue_due,
        due_soon_due=due_soon_due,
        urgent_due=urgent_due,
        far_due=far_due,
    )
    client.__exit__(None, None, None)


def test_manual_upload_provenance_idempotency_and_caps(env):
    cl = _login_client(env.app, "kev_isso", "KevPriority#2026!")
    page = cl.get("/security/kev-priority")
    assert page.status_code == 200
    csrf = _extract_csrf(page.text)
    assert csrf

    raw_bytes = json.dumps(env.sample_catalog).encode("utf-8")
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()

    # Valid upload
    r = cl.post(
        "/security/kev-priority/import",
        data={"csrf_token": csrf},
        files={"file": ("cisa-kev.json", raw_bytes, "application/json")},
        follow_redirects=False,
    )
    assert r.status_code in (302, 303), r.text

    with env.db.conn() as c:
        entries = c.execute("SELECT COUNT(*) FROM kev_catalog_entries").fetchone()[0]
        assert entries == 4  # 4 valid CVEs, 1 invalid skipped
        run = c.execute(
            "SELECT source, catalog_version, entry_count, sha256, actor FROM kev_import_runs WHERE org_id=801 ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert run[0] == "manual_upload"
        assert run[1] == "2026.12.20"
        assert run[2] == 4
        assert run[3] == expected_sha
        assert run[4] == "kev_isso"

    # Idempotent re-import produces exact same 4 entries
    r2 = cl.post(
        "/security/kev-priority/import",
        data={"csrf_token": csrf},
        files={"file": ("cisa-kev.json", raw_bytes, "application/json")},
        follow_redirects=False,
    )
    assert r2.status_code in (302, 303)
    with env.db.conn() as c:
        assert c.execute("SELECT COUNT(*) FROM kev_catalog_entries").fetchone()[0] == 4

    # Invalid JSON rejected with 400
    r_bad = cl.post(
        "/security/kev-priority/import",
        data={"csrf_token": csrf},
        files={"file": ("bad.json", b"{not valid json", "application/json")},
        follow_redirects=False,
    )
    assert r_bad.status_code == 400

    # Oversized upload (> 10 MiB) rejected with 413
    oversized = b"x" * (env.kev_priority.MAX_KEV_UPLOAD_BYTES + 1024)
    r_big = cl.post(
        "/security/kev-priority/import",
        data={"csrf_token": csrf},
        files={"file": ("huge.json", oversized, "application/json")},
        follow_redirects=False,
    )
    assert r_big.status_code == 413


def test_live_feed_off_by_default_and_ssrf_allowlist(env):
    kp = env.kev_priority
    with env.db.conn() as c:
        cfg = kp.get_kev_feed_config(c, 801)
        assert cfg["live_feed_enabled"] is False

    cl = _login_client(env.app, "kev_isso", "KevPriority#2026!")
    csrf = _extract_csrf(cl.get("/security/kev-priority").text)

    # Sync fails while disabled
    r_sync = cl.post("/security/kev-priority/sync", data={"csrf_token": csrf}, follow_redirects=False)
    assert r_sync.status_code == 400

    # SSRF & allowlist validation rejects private IP, non-HTTPS, and untrusted hosts
    for bad_url in (
        "https://172.16.0.10/known_exploited_vulnerabilities.json",
        "http://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "https://evil.example/kev.json",
        "https://raw.githubusercontent.com/untrusted/repo/main/kev.json",
        "https://user:pass@www.cisa.gov/kev.json",
    ):
        with pytest.raises(ValueError):
            kp.validate_kev_feed_url(bad_url)
        r_cfg = cl.post(
            "/security/kev-priority/feed-config",
            data={"csrf_token": csrf, "live_feed_enabled": "1", "feed_url": bad_url},
            follow_redirects=False,
        )
        assert r_cfg.status_code == 400

    # Official allowlisted URLs pass validation
    assert kp.validate_kev_feed_url(kp.DEFAULT_KEV_FEED_URL) == kp.DEFAULT_KEV_FEED_URL
    gh_url = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
    assert kp.validate_kev_feed_url(gh_url) == gh_url


def test_deterministic_correlation_ranking_and_org_isolation(env):
    kp = env.kev_priority
    with env.db.conn() as c:
        alpha = kp.build_kev_prioritization(c, 801)
        beta = kp.build_kev_prioritization(c, 802)

    assert alpha["summary"]["catalog_entries"] == 4
    assert alpha["summary"]["total_matched"] == 4
    assert alpha["summary"]["overdue_count"] == 1
    assert alpha["summary"]["ransomware_count"] == 1

    # Verify deterministic ordering: P0-Overdue > P1-Immediate > P2-Urgent > P3-Scheduled
    priorities = [item["priority"] for item in alpha["items"]]
    cves = [item["cve_id"] for item in alpha["items"]]
    assert priorities == ["P0-Overdue", "P1-Immediate", "P2-Urgent", "P3-Scheduled"]
    assert cves == ["CVE-2026-10001", "CVE-2026-10002", "CVE-2026-10003", "CVE-2026-10004"]

    # Verify SBOM correlation included for CVE-2026-10003
    sbom_item = next(i for i in alpha["items"] if i["cve_id"] == "CVE-2026-10003")
    assert sbom_item["source_type"] == "sbom_comps"
    assert sbom_item["package_name"] == "gammadb-core"

    # Strict org isolation: Org 802 sees ONLY beta-core-01, never Alpha assets
    assert beta["summary"]["total_matched"] == 1
    assert beta["items"][0]["asset_name"] == "beta-core-01"
    assert all(i["org_id"] == 802 for i in beta["items"])
    assert all(i["org_id"] == 801 for i in alpha["items"])


def test_one_click_poam_promotion_uses_conmon_sla_and_dedupes(env):
    kp = env.kev_priority
    with env.db.conn() as c:
        # Configure org 801 ConMon SLA: critical=15d, high=30d
        env.conmon.save_conmon_sla_policy(
            c, 801, critical_days=15, high_days=30, medium_days=90, auto_promote_enabled=False, updated_by="kev_isso"
        )
        res = kp.promote_kev_findings_to_poam(c, 801, actor="kev_isso")

    assert res["promoted"] == 4
    assert res["skipped_existing"] == 0

    by_cve = {i["cve_id"]: i for i in res["items"]}
    # CVE-2026-10002 has KEV due in +4d, ConMon critical SLA is +15d -> min() picks KEV due (+4d)
    assert by_cve["CVE-2026-10002"]["due_date"] == env.due_soon_due
    # CVE-2026-10004 has KEV due in +60d, ConMon high SLA is +30d -> min() picks SLA due (+30d)
    assert by_cve["CVE-2026-10004"]["due_date"] == by_cve["CVE-2026-10004"]["sla_due_date"]
    assert by_cve["CVE-2026-10004"]["due_date"] < env.far_due

    # Second call is idempotent (0 new POA&Ms, 4 skipped)
    with env.db.conn() as c:
        res2 = kp.promote_kev_findings_to_poam(c, 801, actor="kev_isso")
        assert res2["promoted"] == 0
        assert res2["skipped_existing"] == 4
        # Verify audit log recorded
        audit_row = c.execute(
            "SELECT action FROM audit WHERE org_id=801 AND action LIKE '%Promoted 4 CISA KEV%' ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert audit_row is not None


def test_ui_rbac_csp_wcag_and_formula_safe_exports(env):
    # Unauthorized role (Help Desk) gets 403
    cl_hd = _login_client(env.app, "kev_helpdesk", "KevPriority#2026!")
    assert cl_hd.get("/security/kev-priority").status_code == 403

    # Auditor gets 200 read-only view, 403 on promote
    cl_aud = _login_client(env.app, "kev_auditor", "KevPriority#2026!")
    r_aud = cl_aud.get("/security/kev-priority")
    assert r_aud.status_code == 200
    _assert_strict_csp_and_wcag(r_aud.text)
    assert "CVE-2026-10001" in r_aud.text
    csrf_aud = _extract_csrf(r_aud.text)
    assert cl_aud.post("/security/kev-priority/promote", data={"csrf_token": csrf_aud}).status_code == 403

    # ISSO gets 200 full view + formula-safe CSV + SHA-256 JSON export
    cl_isso = _login_client(env.app, "kev_isso", "KevPriority#2026!")
    r_isso = cl_isso.get("/security/kev-priority")
    assert r_isso.status_code == 200
    _assert_strict_csp_and_wcag(r_isso.text)

    r_csv = cl_isso.get("/security/kev-priority/export.csv")
    assert r_csv.status_code == 200
    assert "text/csv" in r_csv.headers["content-type"]
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    assert len(rows) == 4
    formula_row = next(r for r in rows if r["cve_id"] == "CVE-2026-10004")
    assert formula_row["product"].startswith("'="), f"CSV formula not neutralized: {formula_row['product']}"

    r_json = cl_isso.get("/security/kev-priority/export.json")
    assert r_json.status_code == 200
    payload = r_json.json()
    assert len(payload["report_sha256"]) == 64
    assert payload["summary"]["total_matched"] == 4
    assert len(payload["items"]) == 4


def test_api_v1_security_kev_priority_contract_and_isolation(env):
    tok_alpha = _make_token(env.client, env.db, "kev_alpha_ro", 801, "vulns:read")
    tok_wrong_scope = _make_token(env.client, env.db, "kev_noscope", 801, "assets:read")

    # Happy path with filters
    r = env.client.get(
        "/api/v1/security/kev-priority?priority=P0-Overdue&ransomware=known",
        headers={"Authorization": f"Bearer {tok_alpha}"},
    )
    assert r.status_code == 200, r.text
    assert r.headers.get("X-API-Version") == "1"
    assert r.headers.get("X-Request-Id")
    body = r.json()
    assert body["summary"]["org_id"] == 801
    assert body["summary"]["total_matched"] == 4
    assert len(body["items"]) == 1
    assert body["items"][0]["cve_id"] == "CVE-2026-10001"
    assert body["items"][0]["poam_promoted"] is True

    # Invalid parameter returns 400 ErrorEnvelope
    r_bad = env.client.get(
        "/api/v1/security/kev-priority?priority=P9-Invalid",
        headers={"Authorization": f"Bearer {tok_alpha}"},
    )
    assert r_bad.status_code == 400
    assert r_bad.json()["error"]["code"] == "invalid_parameter"

    # Cross-org access rejected with 403
    r_cross = env.client.get(
        "/api/v1/security/kev-priority?org_id=802",
        headers={"Authorization": f"Bearer {tok_alpha}"},
    )
    assert r_cross.status_code == 403

    # Missing scope rejected with 403
    r_scope = env.client.get(
        "/api/v1/security/kev-priority",
        headers={"Authorization": f"Bearer {tok_wrong_scope}"},
    )
    assert r_scope.status_code == 403

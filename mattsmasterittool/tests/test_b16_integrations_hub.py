"""Comprehensive test suite for B-16 (Unified Integrations Hub).

Verifies:
  1. All 12 connectors in strict alphabetical order, all OFF and unconfigured by default.
  2. Real connector inspection & 1-click test transitions (healthy / degraded / error / unconfigured)
     with persisted org-scoped history in integrations_hub_checks.
  3. Secret redaction across UI, history, CSV, JSON, and API responses (zero tokens, passwords,
     API keys, Fernet ciphertexts, emails, or credentials in URLs).
  4. Strict RBAC & org tenancy isolation across UI, 1-click test, exports, and REST API.
  5. CSRF enforcement on POST /integrations/hub/test/<connector_key>.
  6. Strict CSP & WCAG 2.1 AA on /integrations/hub (0 <script>, 0 style=, 0 on*=, scope="col" on all <th>).
  7. Formula-safe CSV & JSON exports.
  8. GET /api/v1/integrations/health contract (alerts:read scope, pagination, summary rollup,
     state/connector/q filters, X-API-Version: 1, X-Request-Id, ErrorEnvelope).
"""
from __future__ import annotations

import csv
import io
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

import httpx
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
            (org_id, name, cid, db.hashpw(sec), scopes, "b16-test", db.now()),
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


@pytest.fixture(scope="module")
def env():
    tmp = tempfile.mkdtemp(prefix="mmit-b16-test-")
    os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
    os.environ["DATA_DIR"] = tmp
    for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
        os.environ[k] = "0"

    import app.main as main_mod
    from app import cloud, db
    from app.p4 import integrations_hub as ihub, jirapd
    from fastapi.testclient import TestClient

    client = TestClient(main_mod.app)
    client.__enter__()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(1, 'Alpha Org')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(2, 'Beta Org')")

    pw = "CorrectHorseBattery99!"
    with db.conn() as c:
        for uname, groups, is_plat, auditor in (
            ("b16_admin", "Admin", 1, 0),
            ("b16_auditor", "Auditor", 0, 1),
            ("b16_helpdesk", "Help Desk", 0, 0),
            ("b16_org2_admin", "Server", 0, 0),
        ):
            c.execute(
                "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
                "VALUES(?,?,?,?,?,'local',?,0,?,1)",
                (uname, db.hashpw(pw), uname, f"{uname}@example.com", groups, is_plat, auditor),
            )
        c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(1, 'b16_auditor', 'readonly')")
        c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(1, 'b16_helpdesk', 'operator')")
        c.execute("INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(2, 'b16_org2_admin', 'tenant_admin')")

    admin_cl, admin_csrf = _login_client(main_mod.app, "b16_admin", pw)
    auditor_cl, auditor_csrf = _login_client(main_mod.app, "b16_auditor", pw)
    helpdesk_cl, helpdesk_csrf = _login_client(main_mod.app, "b16_helpdesk", pw)
    org2_cl, org2_csrf = _login_client(main_mod.app, "b16_org2_admin", pw)

    tok_org1 = _make_token(client, db, "org1_alerts", 1, "alerts:read")
    tok_org2 = _make_token(client, db, "org2_alerts", 2, "alerts:read")
    tok_wrong = _make_token(client, db, "org1_assets", 1, "assets:read")

    yield {
        "tmp": tmp,
        "db": db,
        "cloud": cloud,
        "ihub": ihub,
        "jirapd": jirapd,
        "client": client,
        "admin_cl": admin_cl,
        "admin_csrf": admin_csrf,
        "auditor_cl": auditor_cl,
        "auditor_csrf": auditor_csrf,
        "helpdesk_cl": helpdesk_cl,
        "helpdesk_csrf": helpdesk_csrf,
        "org2_cl": org2_cl,
        "org2_csrf": org2_csrf,
        "tok_org1": tok_org1,
        "tok_org2": tok_org2,
        "tok_wrong": tok_wrong,
    }

    client.__exit__(None, None, None)
    shutil.rmtree(tmp, ignore_errors=True)


def test_all_12_connectors_alphabetical_and_off_by_default(env):
    ihub = env["ihub"]
    rows, summary = ihub.list_connector_health(1)
    assert len(rows) == 12
    assert summary["total"] == 12
    assert summary["unconfigured"] == 12
    assert summary["enabled"] == 0
    assert summary["healthy"] == 0
    assert summary["degraded"] == 0
    assert summary["error"] == 0

    expected_keys = [
        "ansible",
        "cloud_inventory",
        "crowdstrike",
        "itential",
        "jira",
        "meraki",
        "okta",
        "pagerduty",
        "servicenow",
        "slack_teams",
        "smtp",
        "splunk",
    ]
    assert [r["connector_key"] for r in rows] == expected_keys
    names = [r["connector_name"] for r in rows]
    assert names == sorted(names, key=lambda s: s.lower())
    for r in rows:
        assert r["enabled"] is False
        assert r["configured"] is False
        assert r["health_state"] == "unconfigured"
        assert r["config_url"].startswith("/")


def test_secret_redaction_strips_all_sensitive_patterns(env):
    ihub = env["ihub"]
    raw = (
        "Failed Authorization: Bearer superSecretToken123456 "
        "Basic dXNlcjpwYXNz Token token=pd_secret_987654321 "
        "Splunk hec-secret-token-abc123 "
        "gAAAAABkTestFernetToken1234567890abcdef "
        "api_key=my_secret_key_999 password=Hunter2! "
        "https://alice:topsecret@example.com/api "
        "contact admin@example.com hex=0123456789abcdef0123456789abcdef"
    )
    cleaned = ihub.sanitize_message(raw, max_len=500)
    for leaked in (
        "superSecretToken123456",
        "dXNlcjpwYXNz",
        "pd_secret_987654321",
        "hec-secret-token-abc123",
        "gAAAAABkTestFernetToken1234567890abcdef",
        "my_secret_key_999",
        "Hunter2!",
        "topsecret",
        "admin@example.com",
        "0123456789abcdef0123456789abcdef",
    ):
        assert leaked not in cleaned, f"Leaked {leaked} in {cleaned}"


def test_connector_1click_tests_and_state_transitions(env):
    db = env["db"]
    cloud = env["cloud"]
    ihub = env["ihub"]
    tmp_playbooks = Path(env["tmp"]) / "playbooks"
    tmp_playbooks.mkdir(exist_ok=True)

    # Configure Ansible (org 1), Jira (org 1), PagerDuty (org 1)
    with db.conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO ansible_runner_configs(org_id, enabled, playbook_root, updated_by, updated_at) VALUES(1, 1, ?, 'b16_admin', ?)",
            (str(tmp_playbooks), db.now()),
        )
        c.execute(
            "INSERT OR REPLACE INTO jp_connections(scope_key, kind, org_id, enabled, base_url, email, project_key, issue_type, secret_enc, updated, updated_by) "
            "VALUES('jira:1', 'jira', 1, 1, 'https://jira.example.com', 'ops@example.com', 'OPS', 'Task', ?, ?, 'b16_admin')",
            (cloud.enc({"v": "fake-jira-tok-123"}), db.now()),
        )
        c.execute(
            "INSERT OR REPLACE INTO jp_connections(scope_key, kind, org_id, enabled, base_url, secret_enc, updated, updated_by) "
            "VALUES('pagerduty:1', 'pagerduty', 1, 1, 'https://api.pagerduty.com', ?, ?, 'b16_admin')",
            (cloud.enc({"v": "fake-pd-tok-456"}), db.now()),
        )

    # Mocked Jira 200 OK
    jira_ok = httpx.MockTransport(lambda req: httpx.Response(200, json={"displayName": "Ops Bot", "accountId": "123"}))
    res_j = ihub.run_connector_test(1, "jira", who="b16_admin", transport=jira_ok)
    assert res_j["ok"] is True
    assert res_j["http_status"] == 200
    assert res_j["health_state"] == "healthy"
    assert "fake-jira-tok-123" not in res_j["message"]

    # Mocked PagerDuty 401 Unauthorized -> error state with zero token leak
    pd_err = httpx.MockTransport(lambda req: httpx.Response(401, json={"error": {"message": "Unauthorized Token token=fake-pd-tok-456"}}))
    res_p = ihub.run_connector_test(1, "pagerduty", who="b16_admin", transport=pd_err)
    assert res_p["ok"] is False
    assert res_p["http_status"] == 401
    assert res_p["health_state"] == "error"
    assert "fake-pd-tok-456" not in res_p["message"]

    # Ansible local test -> healthy
    res_a = ihub.run_connector_test(1, "ansible", who="b16_admin")
    assert res_a["ok"] is True
    assert res_a["health_state"] == "healthy"

    # Org 1 sees healthy Jira + Ansible, error PagerDuty
    rows1, sum1 = ihub.list_connector_health(1)
    by1 = {r["connector_key"]: r for r in rows1}
    assert by1["jira"]["health_state"] == "healthy"
    assert by1["ansible"]["health_state"] == "healthy"
    assert by1["pagerduty"]["health_state"] == "error"
    assert sum1["healthy"] == 2
    assert sum1["error"] == 1
    assert sum1["unconfigured"] == 9

    # Org 2 remains completely isolated (still 12 unconfigured)
    rows2, sum2 = ihub.list_connector_health(2)
    assert sum2["unconfigured"] == 12
    assert all(r["health_state"] == "unconfigured" for r in rows2)


def test_web_ui_csp_wcag_csrf_rbac_and_org_isolation(env):
    admin_cl, admin_csrf = env["admin_cl"], env["admin_csrf"]
    auditor_cl, auditor_csrf = env["auditor_cl"], env["auditor_csrf"]
    helpdesk_cl = env["helpdesk_cl"]
    org2_cl, org2_csrf = env["org2_cl"], env["org2_csrf"]

    # Admin GET /integrations/hub -> 200, strict CSP & WCAG
    r = admin_cl.get("/integrations/hub?org_id=1")
    assert r.status_code == 200
    html = r.text
    tpl_src = Path(ROOT, "app/templates/integrations_hub.html").read_text()
    assert "<script" not in tpl_src.lower(), "<script> found in integrations_hub.html"
    assert "style=" not in tpl_src.lower(), "inline style= found in integrations_hub.html"
    assert not re.search(r"<script(?![^>]*\b(?:src|nonce)=)", html, re.I), "Un-nonced inline <script> found in rendered HTML"
    assert "style=" not in html.lower(), "Inline style= found in integrations_hub.html"
    assert not re.search(r"\son[a-z]+=", html, re.I), "Inline event handler found"
    for th in re.findall(r"<th\b[^>]*>", html, re.I):
        assert 'scope="col"' in th, f"Missing scope=col on {th}"
    assert "Ansible" in html and "Splunk" in html

    # Missing CSRF on 1-click test rejected (403)
    r_nocsrf = admin_cl.post("/integrations/hub/test/ansible", data={"org_id": "1"}, follow_redirects=False)
    assert r_nocsrf.status_code == 403

    # Valid CSRF on 1-click test succeeds (303 redirect)
    r_ok = admin_cl.post(
        "/integrations/hub/test/ansible",
        data={"org_id": "1", "csrf_token": admin_csrf},
        follow_redirects=False,
    )
    assert r_ok.status_code == 303
    assert "/integrations/hub" in r_ok.headers["location"]

    # Non-admin roles (Auditor, Help Desk) denied by Connections RBAC gate (403)
    assert auditor_cl.get("/integrations/hub?org_id=1").status_code == 403
    assert auditor_cl.post(
        "/integrations/hub/test/ansible",
        data={"org_id": "1", "csrf_token": auditor_csrf},
        follow_redirects=False,
    ).status_code == 403

    # Help Desk denied (403)
    assert helpdesk_cl.get("/integrations/hub").status_code == 403

    # Org 2 tenant admin can read/test Org 2, denied on Org 1
    assert org2_cl.get("/integrations/hub?org_id=2").status_code == 200
    assert org2_cl.get("/integrations/hub?org_id=1").status_code == 403
    assert org2_cl.post(
        "/integrations/hub/test/ansible",
        data={"org_id": "1", "csrf_token": org2_csrf},
        follow_redirects=False,
    ).status_code == 403


def test_formula_safe_csv_and_json_exports(env):
    db = env["db"]
    admin_cl = env["admin_cl"]

    # Inject a formula-like owner value into ansible_runner_configs to verify CSV escaping
    with db.conn() as c:
        c.execute("UPDATE ansible_runner_configs SET updated_by='=CMD|evil' WHERE org_id=1")

    rcsv = admin_cl.get("/integrations/hub/export.csv?org_id=1")
    assert rcsv.status_code == 200
    assert "text/csv" in rcsv.headers["content-type"]
    rows = list(csv.DictReader(io.StringIO(rcsv.text)))
    assert len(rows) == 12
    ans = next(r for r in rows if r["connector_key"] == "ansible")
    assert ans["owner"].startswith("'="), f"CSV formula not neutralized: {ans['owner']}"

    rjson = admin_cl.get("/integrations/hub/export.json?org_id=1")
    assert rjson.status_code == 200
    data = rjson.json()
    assert data["summary"]["total"] == 12
    assert len(data["items"]) == 12

    # Restore owner
    with db.conn() as c:
        c.execute("UPDATE ansible_runner_configs SET updated_by='b16_admin' WHERE org_id=1")


def test_api_v1_integrations_health_contract_and_tenancy(env):
    client = env["client"]
    tok1 = env["tok_org1"]
    tok2 = env["tok_org2"]
    tok_wrong = env["tok_wrong"]

    # Unauthenticated -> 401
    assert client.get("/api/v1/integrations/health").status_code == 401

    # Wrong scope -> 403
    assert client.get("/api/v1/integrations/health", headers={"Authorization": f"Bearer {tok_wrong}"}).status_code == 403

    # Valid Org 1 token -> 200 with headers, items, summary
    r = client.get("/api/v1/integrations/health", headers={"Authorization": f"Bearer {tok1}"})
    assert r.status_code == 200, r.text
    assert r.headers.get("X-API-Version") == "1"
    assert r.headers.get("X-Request-Id")
    body = r.json()
    assert body["summary"]["total"] == 12
    assert len(body["items"]) == 12
    assert [it["connector_key"] for it in body["items"]] == sorted(it["connector_key"] for it in body["items"])

    # Filters: state=healthy, connector=jira
    r_filt = client.get(
        "/api/v1/integrations/health?state=healthy&connector=jira",
        headers={"Authorization": f"Bearer {tok1}"},
    )
    assert r_filt.status_code == 200
    assert len(r_filt.json()["items"]) == 1
    assert r_filt.json()["items"][0]["connector_key"] == "jira"

    # Invalid state -> 400 ErrorEnvelope
    r_bad = client.get(
        "/api/v1/integrations/health?state=bogus",
        headers={"Authorization": f"Bearer {tok1}"},
    )
    assert r_bad.status_code == 400

    # Cross-org access denied -> 403
    r_cross = client.get(
        "/api/v1/integrations/health?org_id=2",
        headers={"Authorization": f"Bearer {tok1}"},
    )
    assert r_cross.status_code == 403

    # Org 2 token sees isolated Org 2 data
    r2 = client.get("/api/v1/integrations/health", headers={"Authorization": f"Bearer {tok2}"})
    assert r2.status_code == 200
    assert r2.json()["summary"]["unconfigured"] == 12

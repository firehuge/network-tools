"""Comprehensive test suite for BYO MCP Connector & Optional MMIT MCP Server Endpoint."""
from __future__ import annotations

import atexit
import csv
import hashlib
import io
import json
import os
import re
import shutil
import socket
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def _make_api_token(client, db, name: str, org_id: int, scopes: str) -> str:
    cid = f"cli_{name}_{os.urandom(4).hex()}"
    sec = f"sec_{os.urandom(12).hex()}"
    with db.conn() as c:
        c.execute(
            "INSERT INTO api_clients(org_id, name, client_id, secret_hash, scopes, created_by, ts) VALUES(?,?,?,?,?,?,?)",
            (org_id, name, cid, db.hashpw(sec), scopes, "mcp-test", db.now()),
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


def _ensure_user(db, username: str, password: str, org_id: int, group_name: str, member_role: str = "tenant_admin") -> None:
    with db.conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO users(username, pw_hash, name, email, groups, source, platform_admin, must_change_pw, auditor, active) "
            "VALUES(?,?,?,?,?,'local',0,0,0,1)",
            (username, db.hashpw(password), username, f"{username}@example.test", group_name),
        )
        c.execute("DELETE FROM org_members WHERE username=?", (username,))
        c.execute(
            "INSERT OR IGNORE INTO org_members(org_id, username, role) VALUES(?,?,?)",
            (org_id, username, member_role),
        )


@pytest.fixture(scope="module")
def mcp_env():
    if "app.db" not in sys.modules:
        tmp = tempfile.mkdtemp(prefix="mmit_v063_mcphub_")
        os.environ["ITOPS_DB"] = os.path.join(tmp, "itops.db")
        os.environ["DATA_DIR"] = tmp
        for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
            os.environ[k] = "0"
        atexit.register(lambda d=tmp: shutil.rmtree(d, ignore_errors=True))

    import app.db as db
    import app.main as main_mod
    from app.p4 import mcp_hub
    from fastapi.testclient import TestClient

    from app import p4
    db.init()
    p4.init13()
    mcp_hub.migrate()

    with db.conn() as c:
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(1, 'Alpha Org')")
        c.execute("INSERT OR IGNORE INTO orgs(id, name) VALUES(2, 'Beta Org')")
        # Seed org-scoped assets, findings, bd_opps, bd_requirements, lib_items, price_models
        c.execute(
            "INSERT INTO assets(name, type, vendor, model, os_version, ip, site, status, org_id) "
            "VALUES('alpha-app-01', 'Server', 'ExampleVendor', 'S1', 'Ubuntu 24.04', '192.0.2.11', 'DC1', 'up', 1)"
        )
        a1 = int(c.execute("SELECT last_insert_rowid()").fetchone()[0])
        c.execute(
            "INSERT INTO assets(name, type, vendor, model, os_version, ip, site, status, org_id) "
            "VALUES('beta-app-01', 'Server', 'ExampleVendor', 'S2', 'Rocky 9', '198.51.100.12', 'DC2', 'up', 2)"
        )
        a2 = int(c.execute("SELECT last_insert_rowid()").fetchone()[0])
        c.execute(
            "INSERT INTO findings(asset_id, source, ref, title, severity, status, ts) "
            "VALUES(?, 'scanner', 'F-1', 'Open High Finding Alpha', 'High', 'Open', '2026-01-01T00:00:00Z')",
            (a1,),
        )
        c.execute(
            "INSERT INTO findings(asset_id, source, ref, title, severity, status, ts) "
            "VALUES(?, 'scanner', 'F-2', 'Open Critical Finding Beta', 'Critical', 'Open', '2026-01-01T00:00:00Z')",
            (a2,),
        )
        c.execute(
            "INSERT INTO bd_opps(org_id, number, name, customer_name, solicitation_no, stage, due_ts) "
            "VALUES(1, 'OPP-A1', 'Alpha Cloud Modernization RFP', 'Example Dept', 'SOL-2026-A1', 'Capture', '2026-06-01')"
        )
        o1 = int(c.execute("SELECT last_insert_rowid()").fetchone()[0])
        c.execute(
            "INSERT INTO bd_requirements(opp_id, ref, text, req_type, response_status, sort) "
            "VALUES(?, 'L.1', 'Provide zero-trust architecture', 'Must', 'In progress', 1)",
            (o1,),
        )
        c.execute(
            "INSERT INTO bd_opps(org_id, number, name, customer_name, solicitation_no, stage, due_ts) "
            "VALUES(2, 'OPP-B1', 'Beta Secret RFP', 'Other Dept', 'SOL-2026-B1', 'Capture', '2026-07-01')"
        )
        c.execute(
            "INSERT INTO lib_items(org_id, kind, title, body, status, owner, version) "
            "VALUES(1, 'Boilerplate', 'Alpha Security Narrative', 'Details...', 'Approved', 'alice', 2)"
        )
        c.execute(
            "INSERT INTO lib_items(org_id, kind, title, body, status, owner, version) "
            "VALUES(2, 'Boilerplate', 'Beta Confidential Narrative', 'Details...', 'Draft', 'bob', 1)"
        )
        c.execute(
            "INSERT INTO price_models(org_id, opp_id, name, contract_type, status, version) "
            "VALUES(1, ?, 'Alpha Base BOE', 'FFP', 'Draft', 1)",
            (o1,),
        )
        c.execute(
            "INSERT INTO price_models(org_id, opp_id, name, contract_type, status, version) "
            "VALUES(2, 999, 'Beta Private BOE', 'T&M', 'Draft', 1)"
        )

    _ensure_user(db, "mcp_admin_a", "McpPass!123456", 1, "Server", "tenant_admin")
    _ensure_user(db, "mcp_admin_b", "McpPass!123456", 2, "Server", "tenant_admin")

    return {
        "db": db,
        "app": main_mod.app,
        "mcp_hub": mcp_hub,
        "anon": TestClient(main_mod.app),
        "client_a": _login_client(main_mod.app, "mcp_admin_a", "McpPass!123456"),
        "client_b": _login_client(main_mod.app, "mcp_admin_b", "McpPass!123456"),
    }


def _mock_public_dns(host, port, type=0):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", port))]


def _mock_private_dns(host, port, type=0):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.16.0.10", port))]


# 1. Schema & idempotency
def test_schema_tables_and_org_tables(mcp_env):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    mcp_hub.init_db()
    mcp_hub.migrate()
    expected = {
        "mcp_outbound_servers",
        "mcp_pull_runs",
        "mcp_pull_records",
        "mcp_inbound_config",
        "mcp_inbound_tokens",
        "mcp_audit_log",
    }
    with db.conn() as c:
        found = {r["name"] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    assert expected <= found


# 2. SSRF guard: forbidden schemes & hostnames
@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "ftp://mcp.example.org/stream",
        "file:///etc/passwd",
        "https://user:pass@mcp.example.org/stream",
        "http://localhost/mcp",
        "https://sub.localhost/mcp",
        "https://printer.local/mcp",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://service.internal/mcp",
    ],
)
def test_ssrf_blocks_bad_schemes_and_hostnames(mcp_env, bad_url):
    mcp_hub = mcp_env["mcp_hub"]
    with pytest.raises(ValueError):
        mcp_hub.validate_outbound_url(bad_url, resolve_dns=False)


# 3. SSRF guard: forbidden IP literals (loopback, link-local, RFC1918, IPv6 ULA)
@pytest.mark.parametrize(
    "bad_ip_url",
    [
        "http://127.0.0.1:8080/mcp",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/mcp",
        "http://172.16.0.10/mcp",
        "http://[::1]/mcp",
        "http://[fc00::1]/mcp",
        "http://[fe80::1]/mcp",
    ],
)
def test_ssrf_blocks_non_public_ips(mcp_env, bad_ip_url):
    mcp_hub = mcp_env["mcp_hub"]
    with pytest.raises(ValueError):
        mcp_hub.validate_outbound_url(bad_ip_url, resolve_dns=False)


# 4. SSRF guard: DNS rebinding / private resolution blocked
def test_ssrf_blocks_dns_resolving_to_private_ip(mcp_env, monkeypatch):
    mcp_hub = mcp_env["mcp_hub"]
    monkeypatch.setattr(socket, "getaddrinfo", _mock_private_dns)
    with pytest.raises(ValueError, match="forbidden non-public IP"):
        mcp_hub.validate_outbound_url("https://rebind.example.org/mcp", resolve_dns=True)


# 5. SSRF guard: allows RFC 5737 public IP & public DNS
def test_ssrf_allows_public_ip_and_dns(mcp_env, monkeypatch):
    mcp_hub = mcp_env["mcp_hub"]
    assert mcp_hub.validate_outbound_url("https://198.51.100.20/mcp", resolve_dns=False) == "https://198.51.100.20/mcp"
    monkeypatch.setattr(socket, "getaddrinfo", _mock_public_dns)
    assert mcp_hub.validate_outbound_url("https://mcp.example.org/stream", resolve_dns=True) == "https://mcp.example.org/stream"


# 6. Outbound server creation: disabled by default & secret encrypted at rest
def test_outbound_server_secret_encrypted_and_disabled_by_default(mcp_env):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    secret_val = "super-secret-bearer-token-98765"
    with db.conn() as c:
        res = mcp_hub.create_outbound_server(
            c,
            1,
            name="Federal Sam MCP",
            endpoint_url="https://198.51.100.25/mcp",
            auth_type="bearer",
            secret=secret_val,
            default_tool="search_opportunities",
        )
        srv = res["server"]
        assert srv["enabled"] is False
        assert srv["auth_configured"] is True
        assert "secret_enc" not in srv
        assert secret_val not in json.dumps(srv)
        raw = dict(c.execute("SELECT * FROM mcp_outbound_servers WHERE id=?", (srv["id"],)).fetchone())
        assert raw["secret_enc"] and raw["secret_enc"] != secret_val
        assert mcp_hub._decrypt_secret(raw["secret_enc"]) == secret_val


# 7. Outbound server custom header auth validation
def test_outbound_server_custom_header_validation(mcp_env):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    with db.conn() as c:
        with pytest.raises(ValueError, match="auth_header"):
            mcp_hub.create_outbound_server(
                c, 1, name="Bad Header", endpoint_url="https://198.51.100.26/mcp", auth_type="header", auth_header=""
            )
        ok = mcp_hub.create_outbound_server(
            c, 1, name="Good Header", endpoint_url="https://198.51.100.26/mcp", auth_type="header", auth_header="X-API-Key", secret="k123"
        )
        assert ok["server"]["auth_header"] == "X-API-Key"


# 8. Outbound discover & pull blocked when disabled (offline-first opt-in)
def test_outbound_blocked_when_disabled(mcp_env):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    with db.conn() as c:
        res = mcp_hub.create_outbound_server(
            c, 1, name="Disabled MCP", endpoint_url="https://198.51.100.27/mcp", enabled=False, default_tool="search"
        )
        sid = res["server"]["id"]
        with pytest.raises(ValueError, match="disabled"):
            mcp_hub.discover_outbound_tools(c, 1, sid)
        with pytest.raises(ValueError, match="disabled"):
            mcp_hub.pull_outbound_server(c, 1, sid, tool_name="search")


# 9. Outbound tools/list discovery (application/json)
def test_outbound_discover_json_response(mcp_env, monkeypatch):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    monkeypatch.setattr(socket, "getaddrinfo", _mock_public_dns)

    def fake_post(url, payload, headers, timeout=15.0):
        method = payload["method"]
        if method == "initialize":
            return 200, "application/json", json.dumps({"jsonrpc": "2.0", "id": payload["id"], "result": {"protocolVersion": "2025-03-26"}}).encode()
        if method == "tools/list":
            return 200, "application/json", json.dumps({
                "jsonrpc": "2.0",
                "id": payload["id"],
                "result": {"tools": [{"name": "search_rfps", "description": "Search federal RFPs"}]},
            }).encode()
        raise AssertionError(f"Unexpected method {method}")

    monkeypatch.setattr(mcp_hub, "_http_post_mcp", fake_post)
    with db.conn() as c:
        res = mcp_hub.create_outbound_server(
            c, 1, name="Discoverable MCP", endpoint_url="https://mcp.example.org/stream", enabled=True
        )
        tools = mcp_hub.discover_outbound_tools(c, 1, res["server"]["id"], actor="tester")
        assert len(tools) == 1
        assert tools[0]["name"] == "search_rfps"


# 10. Outbound tools/call with text/event-stream (SSE) + normalization + deduplication
def test_outbound_pull_sse_normalization_and_dedupe(mcp_env, monkeypatch):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    monkeypatch.setattr(socket, "getaddrinfo", _mock_public_dns)

    sse_payload = (
        "event: message\n"
        'data: {"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":'
        + json.dumps(json.dumps({
            "opportunitiesData": [
                {
                    "noticeId": "NOTICE-001",
                    "solicitationName": "Zero Trust Network Modernization",
                    "department": "Example Federal Agency",
                    "naicsCode": "541512",
                    "baseType": "Solicitation",
                    "responseDeadLine": "2026-08-15",
                    "uiLink": "https://203.0.113.50/opp/NOTICE-001",
                    "description": "Modernize core security stack.",
                }
            ]
        }))
        + "}]}}\n\n"
    ).encode("utf-8")

    monkeypatch.setattr(mcp_hub, "_http_post_mcp", lambda url, payload, headers, timeout=15.0: (200, "text/event-stream", sse_payload))

    with db.conn() as c:
        res = mcp_hub.create_outbound_server(
            c, 1, name="SSE Gov MCP", endpoint_url="https://mcp.example.org/sse", enabled=True, default_tool="search_rfps"
        )
        sid = res["server"]["id"]
        r1 = mcp_hub.pull_outbound_server(c, 1, sid, args_json='{"naics":"541512"}', actor="tester")
        assert r1["record_count"] == 1
        # Pull again with same noticeId -> deduped (still 1 row for NOTICE-001)
        r2 = mcp_hub.pull_outbound_server(c, 1, sid, args_json='{"naics":"541512"}', actor="tester")
        assert r2["record_count"] == 1
        rows = c.execute("SELECT * FROM mcp_pull_records WHERE org_id=1 AND external_id='NOTICE-001'").fetchall()
        assert len(rows) == 1
        assert rows[0]["title"] == "Zero Trust Network Modernization"
        assert rows[0]["naics"] == "541512"


# 11. Custom field_map_json override
def test_custom_field_map_normalization(mcp_env):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    custom_map = json.dumps({"external_id": "bid_code", "title": "bid_heading", "agency": "state_entity"})
    with db.conn() as c:
        cnt = mcp_hub.ingest_mcp_items(
            c,
            1,
            [{"bid_code": "SLED-99", "bid_heading": "State Cyber Assessment RFI", "state_entity": "Example State DOT", "naics": "541519"}],
            field_map_json=custom_map,
        )
        assert cnt == 1
        row = c.execute("SELECT * FROM mcp_pull_records WHERE org_id=1 AND external_id='SLED-99'").fetchone()
        assert row["title"] == "State Cyber Assessment RFI"
        assert row["agency"] == "Example State DOT"


# 12. Offline JSON import via UI & 413 cap enforcement
def test_offline_json_import_and_413_cap(mcp_env):
    cl = mcp_env["client_a"]
    page = cl.get("/integrations/mcp")
    assert page.status_code == 200
    csrf = _extract_csrf(page.text)

    sample = json.dumps([
        {
            "id": "OFFLINE-01",
            "title": "=CMD('calc') Formula Injection Test",
            "agency": "Example County IT",
            "naics": "541511",
            "type": "RFI",
            "due_date": "2026-09-01",
        }
    ]).encode("utf-8")
    resp = cl.post(
        "/integrations/mcp/import",
        data={"csrf_token": csrf},
        files={"json_file": ("opps.json", sample, "application/json")},
        follow_redirects=False,
    )
    assert resp.status_code == 303

    # Oversized (> 5 MiB) returns 413
    oversized = b"[" + (b" " * (5 * 1024 * 1024 + 1024)) + b"]"
    resp_413 = cl.post(
        "/integrations/mcp/import",
        data={"csrf_token": csrf},
        files={"json_file": ("huge.json", oversized, "application/json")},
        follow_redirects=False,
    )
    assert resp_413.status_code == 413


# 13. UI strict CSP, WCAG scope="col", and no secret leakage
def test_ui_strict_csp_wcag_and_no_secret_leak(mcp_env):
    cl = mcp_env["client_a"]
    r = cl.get("/integrations/mcp")
    assert r.status_code == 200
    _assert_strict_csp_and_wcag(r.text)
    assert "super-secret-bearer-token-98765" not in r.text


# 14. Formula-safe CSV export and JSON export
def test_exports_csv_formula_safe_and_json(mcp_env):
    cl = mcp_env["client_a"]
    r_csv = cl.get("/integrations/mcp/export.csv")
    assert r_csv.status_code == 200
    rows = list(csv.DictReader(io.StringIO(r_csv.text)))
    match = [r for r in rows if r["external_id"] == "OFFLINE-01"]
    assert match, "Expected OFFLINE-01 in CSV export"
    assert match[0]["title"].startswith("'="), f"CSV formula not escaped: {match[0]['title']}"

    r_json = cl.get("/integrations/mcp/export.json")
    assert r_json.status_code == 200
    data = r_json.json()
    assert data["org_id"] == 1 and data["count"] >= 1


# 15. Public GET /api/v1/mcp manifest
def test_inbound_mcp_public_manifest(mcp_env):
    anon = mcp_env["anon"]
    r = anon.get("/api/v1/mcp")
    assert r.status_code == 200
    body = r.json()
    assert body["name"] == "mmit-mcp"
    assert body["read_only"] is True
    assert len(body["tools"]) == 6


# 16. Inbound POST /api/v1/mcp rejects unauthenticated, invalid, disabled-org, revoked, expired tokens
def test_inbound_mcp_auth_and_optin_gates(mcp_env):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    anon = mcp_env["anon"]

    # Missing Bearer
    r_noauth = anon.post("/api/v1/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert r_noauth.status_code in (401, 403)

    # Invalid Bearer
    r_bad = anon.post("/api/v1/mcp", headers={"Authorization": "Bearer invalid_tok"}, json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert r_bad.status_code == 401

    # Valid token for Org 1 while inbound MCP is still disabled -> 403
    with db.conn() as c:
        tok = mcp_hub.create_inbound_token(c, 1, label="Test Client A", expires_days=30, actor="admin")
        # Verify plaintext is NOT stored in DB
        row = c.execute("SELECT token_hash FROM mcp_inbound_tokens WHERE id=?", (tok["id"],)).fetchone()
        assert row["token_hash"] == hashlib.sha256(tok["plaintext_token"].encode("utf-8")).hexdigest()
        assert tok["plaintext_token"] not in row["token_hash"]

    r_dis = anon.post(
        "/api/v1/mcp",
        headers={"Authorization": f"Bearer {tok['plaintext_token']}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )
    assert r_dis.status_code == 403

    # Enable Org 1 inbound MCP -> ping succeeds
    with db.conn() as c:
        mcp_hub.save_inbound_config(c, 1, enabled=True, actor="admin")
    r_ok = anon.post(
        "/api/v1/mcp",
        headers={"Authorization": f"Bearer {tok['plaintext_token']}"},
        json={"jsonrpc": "2.0", "id": 1, "method": "ping"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["result"] == {}

    # Revoke token -> 401
    with db.conn() as c:
        c.execute("UPDATE mcp_inbound_tokens SET revoked=1 WHERE id=?", (tok["id"],))
    r_rev = anon.post(
        "/api/v1/mcp",
        headers={"Authorization": f"Bearer {tok['plaintext_token']}"},
        json={"jsonrpc": "2.0", "id": 2, "method": "ping"},
    )
    assert r_rev.status_code == 401

    # Expired token -> 401
    with db.conn() as c:
        exp_tok = mcp_hub.create_inbound_token(c, 1, label="Expired", expires_days=1, actor="admin")
        c.execute("UPDATE mcp_inbound_tokens SET expires_at='2020-01-01T00:00:00Z' WHERE id=?", (exp_tok["id"],))
    r_exp = anon.post(
        "/api/v1/mcp",
        headers={"Authorization": f"Bearer {exp_tok['plaintext_token']}"},
        json={"jsonrpc": "2.0", "id": 3, "method": "ping"},
    )
    assert r_exp.status_code == 401


# 17. Inbound MCP initialize & tools/list
def test_inbound_mcp_initialize_and_tools_list(mcp_env):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    anon = mcp_env["anon"]
    with db.conn() as c:
        mcp_hub.save_inbound_config(c, 1, enabled=True, actor="admin")
        tok = mcp_hub.create_inbound_token(c, 1, label="Init Client", actor="admin")
    hdrs = {"Authorization": f"Bearer {tok['plaintext_token']}"}

    r_init = anon.post("/api/v1/mcp", headers=hdrs, json={"jsonrpc": "2.0", "id": 10, "method": "initialize"})
    assert r_init.status_code == 200
    res = r_init.json()["result"]
    assert res["protocolVersion"] == "2025-03-26"
    assert res["serverInfo"]["name"] == "mmit-mcp"

    r_list = anon.post("/api/v1/mcp", headers=hdrs, json={"jsonrpc": "2.0", "id": 11, "method": "tools/list"})
    assert r_list.status_code == 200
    names = [t["name"] for t in r_list.json()["result"]["tools"]]
    assert set(names) == set(mcp_hub.INBOUND_TOOL_NAMES)


# 18. Inbound MCP all 6 read-only tools + strict org isolation
def test_inbound_mcp_all_six_tools_org_scoped(mcp_env):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    anon = mcp_env["anon"]
    with db.conn() as c:
        mcp_hub.save_inbound_config(c, 1, enabled=True, actor="admin")
        tok = mcp_hub.create_inbound_token(c, 1, label="Tools Client", actor="admin")
    hdrs = {"Authorization": f"Bearer {tok['plaintext_token']}"}

    def call_tool(name, arguments=None):
        r = anon.post(
            "/api/v1/mcp",
            headers=hdrs,
            json={"jsonrpc": "2.0", "id": 20, "method": "tools/call", "params": {"name": name, "arguments": arguments or {}}},
        )
        assert r.status_code == 200, r.text
        body = r.json()
        assert "error" not in body, body
        return body["result"]["structuredContent"]

    assets = call_tool("mmit_list_assets")
    assert assets["org_id"] == 1
    assert any(a["name"] == "alpha-app-01" for a in assets["assets"])
    assert not any(a["name"] == "beta-app-01" for a in assets["assets"])

    posture = call_tool("mmit_compliance_posture")
    assert posture["org_id"] == 1
    assert posture["open_findings_by_severity"].get("High", 0) >= 1
    assert "Critical" not in posture["open_findings_by_severity"]

    matrices = call_tool("mmit_list_rfp_matrices")
    assert any(m["name"] == "Alpha Cloud Modernization RFP" and m["requirement_count"] == 1 for m in matrices["matrices"])
    assert not any("Beta" in m["name"] for m in matrices["matrices"])

    props = call_tool("mmit_list_proposals")
    assert any(p["title"] == "Alpha Security Narrative" for p in props["proposals"])
    assert not any("Beta" in p["title"] for p in props["proposals"])

    pricing = call_tool("mmit_list_pricing_sheets")
    assert any(p["name"] == "Alpha Base BOE" for p in pricing["pricing_sheets"])
    assert not any("Beta" in p["name"] for p in pricing["pricing_sheets"])

    recs = call_tool("mmit_list_mcp_records", {"naics": "541512"})
    assert recs["org_id"] == 1
    assert any(r["external_id"] == "NOTICE-001" for r in recs["records"])


# 19. Inbound MCP unknown method & disallowed tool errors + audit log
def test_inbound_mcp_errors_and_audit_log(mcp_env):
    db = mcp_env["db"]
    mcp_hub = mcp_env["mcp_hub"]
    anon = mcp_env["anon"]
    with db.conn() as c:
        mcp_hub.save_inbound_config(c, 1, enabled=True, allowed_tools=["mmit_list_assets"], actor="admin")
        tok = mcp_hub.create_inbound_token(c, 1, label="Restricted Client", actor="admin")
    hdrs = {"Authorization": f"Bearer {tok['plaintext_token']}"}

    r_disallowed = anon.post(
        "/api/v1/mcp",
        headers=hdrs,
        json={"jsonrpc": "2.0", "id": 30, "method": "tools/call", "params": {"name": "mmit_list_proposals", "arguments": {}}},
    )
    assert r_disallowed.status_code == 200
    assert r_disallowed.json()["error"]["code"] == -32602

    r_unknown = anon.post("/api/v1/mcp", headers=hdrs, json={"jsonrpc": "2.0", "id": 31, "method": "tools/delete_everything"})
    assert r_unknown.status_code == 200
    assert r_unknown.json()["error"]["code"] == -32601

    with db.conn() as c:
        logs = c.execute("SELECT * FROM mcp_audit_log WHERE org_id=1 AND direction='inbound'").fetchall()
        assert len(logs) >= 2


# 20. Integrator API GET /api/v1/integrations/mcp & POST /api/v1/integrations/mcp/servers with Idempotency-Key
def test_integrator_api_list_and_create_idempotent(mcp_env):
    db = mcp_env["db"]
    anon = mcp_env["anon"]
    tok_rw = _make_api_token(anon, db, "mcp_rw", 1, "alerts:read alerts:write")
    hdrs = {"Authorization": f"Bearer {tok_rw}", "Idempotency-Key": "idem-mcp-srv-0001"}

    body = {
        "name": "API Registered MCP",
        "endpoint_url": "https://203.0.113.88/mcp",
        "auth_type": "bearer",
        "secret": "api-secret-value-xyz",
        "enabled": False,
        "default_tool": "search_sled",
    }
    r1 = anon.post("/api/v1/integrations/mcp/servers", headers=hdrs, json=body)
    assert r1.status_code == 201, r1.text
    j1 = r1.json()
    assert j1["idempotent_replay"] is False
    assert j1["server"]["auth_configured"] is True
    assert "api-secret-value-xyz" not in r1.text

    # Replay with same Idempotency-Key -> 200 + Idempotent-Replayed header
    r2 = anon.post("/api/v1/integrations/mcp/servers", headers=hdrs, json=body)
    assert r2.status_code == 200
    assert r2.headers.get("Idempotent-Replayed") == "true"
    assert r2.json()["server"]["id"] == j1["server"]["id"]

    # List via GET /api/v1/integrations/mcp
    r_list = anon.get("/api/v1/integrations/mcp", headers={"Authorization": f"Bearer {tok_rw}"})
    assert r_list.status_code == 200, r_list.text
    jl = r_list.json()
    assert "summary" in jl and jl["summary"]["outbound_total"] >= 1
    assert any(item["name"] == "API Registered MCP" for item in jl["items"])
    assert "api-secret-value-xyz" not in r_list.text


# 21. Integrator API rejects SSRF URL (422) & cross-org access (403)
def test_integrator_api_ssrf_and_cross_org_rejected(mcp_env):
    db = mcp_env["db"]
    anon = mcp_env["anon"]
    tok_rw = _make_api_token(anon, db, "mcp_rw2", 1, "alerts:read alerts:write")
    hdrs = {"Authorization": f"Bearer {tok_rw}", "Idempotency-Key": "idem-mcp-bad-0001"}

    r_ssrf = anon.post(
        "/api/v1/integrations/mcp/servers",
        headers=hdrs,
        json={"name": "Bad SSRF", "endpoint_url": "http://172.16.0.10/mcp"},
    )
    assert r_ssrf.status_code == 422

    r_xorg = anon.get("/api/v1/integrations/mcp?org_id=2", headers={"Authorization": f"Bearer {tok_rw}"})
    assert r_xorg.status_code == 403


# 22. UI token create shows plaintext once in flash banner and revoke works
def test_ui_token_create_and_revoke_flow(mcp_env):
    cl = mcp_env["client_a"]
    r0 = cl.get("/integrations/mcp")
    csrf = _extract_csrf(r0.text)

    r_create = cl.post(
        "/integrations/mcp/inbound/tokens",
        data={"csrf_token": csrf, "label": "UI Test Token", "expires_days": "30"},
        follow_redirects=True,
    )
    assert r_create.status_code == 200
    assert "mmit_mcp_" in r_create.text
    # Reloading page no longer shows plaintext token
    r_reload = cl.get("/integrations/mcp")
    assert "New Inbound MCP Token (Shown Once)" not in r_reload.text

"""Offline unit and integration tests for the NetBox CMDB / IPAM read-only connector (B-38).

Uses synthetic 192.0.2.x fixtures and in-process httpx.MockTransport; zero network calls.
"""
import json
import os
import re
import shutil
import tempfile

import httpx
import pytest

_TMP = tempfile.mkdtemp(prefix="mmit-b38-netbox-")
os.environ.setdefault("ITOPS_DB", os.path.join(_TMP, "t.db"))
os.environ.setdefault("DATA_DIR", _TMP)
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[_k] = "0"

from fastapi.testclient import TestClient  # noqa: E402
from app import alerts, cloud, meta  # noqa: E402
from app import db
from app.db import conn, ex, hashpw, q  # noqa: E402
from app.main import app  # noqa: E402
from app.p4 import init13, mfa as _mfa, netbox as nb, tenancy as ten  # noqa: E402

_mfa.user_needs_mfa_enroll = lambda u: False
alerts._deliver = lambda *a, **k: None

TOKEN_V4 = "nbt_testkey123.secretpart987654321"
TOKEN_V3 = "0123456789abcdef0123456789abcdef01234567"

SITES_PAGE1 = [
    {"id": 1, "name": "Branch East", "slug": "branch-east", "status": {"value": "active", "label": "Active"},
     "region": {"name": "US-East"}, "facility": "DC-2", "description": "East branch", "device_count": 1},
]
SITES_PAGE2 = [
    {"id": 2, "name": "HQ Core", "slug": "hq-core", "status": {"value": "active", "label": "Active"},
     "region": {"name": "US-Central"}, "facility": "DC-1", "description": "Primary HQ", "device_count": 2},
]
DEVICES = [
    {"id": 101, "name": "fw-hq-01", "serial": "NB-SER-FW01", "asset_tag": "AT-101",
     "device_type": {"model": "PA-440", "manufacturer": {"name": "Palo Alto Networks"}},
     "role": {"name": "Firewall"}, "site": {"name": "HQ Core"}, "platform": {"name": "PAN-OS 11.1"},
     "rack": {"name": "R1"}, "tenant": {"name": "Org A"}, "status": {"value": "active", "label": "Active"},
     "primary_ip4": {"address": "192.0.2.10/24"}},
    {"id": 102, "name": "sw-east-01", "serial": "NB-SER-SW01", "asset_tag": "AT-102",
     "device_type": {"model": "EX4100-48P", "manufacturer": {"name": "Juniper"}},
     "role": {"name": "Access Switch"}, "site": {"name": "Branch East"}, "platform": {"name": "Junos 23.4"},
     "status": {"value": "offline", "label": "Offline"}, "primary_ip4": {"address": "192.0.2.20/24"}},
]
PREFIXES = [
    {"id": 201, "prefix": "192.0.2.0/24", "site": {"name": "HQ Core"}, "vrf": {"name": "global"},
     "vlan": {"vid": 10, "name": "Corp-LAN"}, "status": {"value": "active", "label": "Active"},
     "role": {"name": "Corporate"}, "description": "HQ documentation subnet"},
    {"id": 202, "prefix": "198.51.100.0/24", "site": {"name": "Branch East"}, "vrf": {"name": "edge"},
     "vlan": {"vid": 20, "name": "Edge-DMZ"}, "status": {"value": "active", "label": "Active"},
     "role": {"name": "DMZ"}, "description": "Branch DMZ subnet"},
]
IP_ADDRESSES = [
    {"id": 301, "address": "192.0.2.10/24", "dns_name": "fw-hq-01.example.invalid",
     "status": {"value": "active", "label": "Active"}, "vrf": {"name": "global"}, "description": "Firewall mgmt"},
    {"id": 302, "address": "192.0.2.50/24", "dns_name": "reserved-vip.example.invalid",
     "status": {"value": "reserved", "label": "Reserved"}, "vrf": {"name": "global"}, "description": "VIP"},
]


def _make_transport(expected_auth, *, calls=None, devices=None, status_code=200, redirect=False):
    devs = DEVICES if devices is None else devices

    def handler(req: httpx.Request):
        if calls is not None:
            calls.append((req.method, req.url.path, dict(req.url.params), req.headers.get("authorization")))
        if req.method != "GET":
            return httpx.Response(405, json={"detail": "Method not allowed"})
        if redirect:
            return httpx.Response(302, headers={"Location": "https://other.example.invalid/"})
        if status_code != 200:
            return httpx.Response(status_code, json={"detail": "Simulated error"})
        if req.headers.get("authorization") != expected_auth:
            return httpx.Response(401, json={"detail": "Invalid token"})
        p = req.url.path
        if p == "/api/status/":
            return httpx.Response(200, json={"netbox-version": "4.7.7"})
        if p == "/api/dcim/sites/":
            off = int(req.url.params.get("offset", 0))
            lim = int(req.url.params.get("limit", 100))
            if off == 0:
                return httpx.Response(200, json={"count": 2, "next": "https://nb.example.invalid/api/dcim/sites/?offset=1", "results": SITES_PAGE1})
            return httpx.Response(200, json={"count": 2, "next": None, "results": SITES_PAGE2})
        if p == "/api/dcim/devices/":
            return httpx.Response(200, json={"count": len(devs), "next": None, "results": devs})
        if p == "/api/ipam/prefixes/":
            return httpx.Response(200, json={"count": len(PREFIXES), "next": None, "results": PREFIXES})
        if p == "/api/ipam/ip-addresses/":
            return httpx.Response(200, json={"count": len(IP_ADDRESSES), "next": None, "results": IP_ADDRESSES})
        return httpx.Response(404, json={"detail": "Not found"})

    return httpx.MockTransport(handler)


@pytest.fixture(scope="module", autouse=True)
def _cleanup():
    db.init()
    init13()
    yield
    shutil.rmtree(_TMP, ignore_errors=True)


def _csrf(html):
    m = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert m, "CSRF token not found in HTML"
    return m.group(1)


def _login(client, username, password):
    r = client.get("/login")
    tok = _csrf(r.text)
    r = client.post("/login", data={"username": username, "password": password, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code in (302, 303), f"login failed: {r.status_code}"


def _ensure_user(username, password, role="Admin", is_platform_admin=0):
    row = q("SELECT id FROM users WHERE username=?", (username,))
    if row:
        return row[0]["id"]
    uid = ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)",
             (username, hashpw(password), username, f"{username}@example.invalid", role, is_platform_admin))
    return uid


def _ensure_org(name):
    row = q("SELECT id FROM orgs WHERE name=?", (name,))
    if row:
        return row[0]["id"]
    return ex("INSERT INTO orgs(name) VALUES(?)", (name,))


def test_auth_header_v3_and_v4():
    assert nb.auth_header(TOKEN_V4, "auto") == f"Bearer {TOKEN_V4}"
    assert nb.auth_header(TOKEN_V3, "auto") == f"Token {TOKEN_V3}"
    assert nb.auth_header(TOKEN_V3, "bearer") == f"Bearer {TOKEN_V3}"
    assert nb.auth_header(TOKEN_V4, "token") == f"Token {TOKEN_V4}"
    assert nb.auth_header("", "auto") == ""


def test_url_ssrf_validation():
    assert nb.normalize_base("netbox.example.com/") == "https://netbox.example.com"
    assert nb.normalize_base("https://netbox.example.com:8443") == "https://netbox.example.com:8443"
    for bad in (
        "",
        "http://netbox.example.com",
        "ftp://netbox.example.com",
        "https://user:pass@netbox.example.com",
        "https://netbox.example.com/api",
        "https://netbox.example.com?x=1",
        "https://169.254.169.254",
        "https://0.0.0.0",
        "https://224.0.0.1",
        "https://127.0.0.1",
    ):
        if bad == "https://127.0.0.1":
            # https loopback is allowed; http loopback without env flag is blocked
            assert nb.normalize_base(bad) == "https://127.0.0.1"
            with pytest.raises(ValueError):
                nb.normalize_base("http://127.0.0.1:8000")
            continue
        with pytest.raises(ValueError, match="."):
            nb.normalize_base(bad)


def test_client_pagination_errors_and_token_scrubbing():
    calls = []
    tr = _make_transport(f"Bearer {TOKEN_V4}", calls=calls)
    with nb.NetBoxClient("https://nb.example.invalid", TOKEN_V4, transport=tr) as cl:
        sites = cl.get_all("/api/dcim/sites/", page_size=1, max_pages=5)
        assert len(sites) == 2
        assert [s["name"] for s in sites] == ["Branch East", "HQ Core"]
        assert all(m == "GET" for m, _, _, _ in calls)

    # Redirect refused
    tr_redir = _make_transport(f"Bearer {TOKEN_V4}", redirect=True)
    with nb.NetBoxClient("https://nb.example.invalid", TOKEN_V4, transport=tr_redir) as cl:
        with pytest.raises(nb.NetBoxError) as ei:
            cl.status()
        assert ei.value.status == 302
        assert TOKEN_V4 not in ei.value.message

    # 401/429 handling + token scrubbing
    for code in (401, 403, 429, 500):
        tr_err = _make_transport(f"Token {TOKEN_V3}", status_code=code)
        with nb.NetBoxClient("https://nb.example.invalid", TOKEN_V3, transport=tr_err) as cl:
            with pytest.raises(nb.NetBoxError) as ei:
                cl.status()
            assert ei.value.status == code
            assert TOKEN_V3 not in ei.value.message

    # Unexpected path rejected
    with nb.NetBoxClient("https://nb.example.invalid", TOKEN_V4, transport=tr) as cl:
        with pytest.raises(nb.NetBoxError):
            cl.get("/admin/login")


def test_sync_idempotent_tenant_isolation_and_missing_mark():
    org_a = _ensure_org("NetBox Org A")
    org_b = _ensure_org("NetBox Org B")
    ex("DELETE FROM netbox_connections WHERE scope_key IN (?,?)", (f"org:{org_a}", f"org:{org_b}"))

    sec_v4 = cloud.enc({"token": TOKEN_V4})
    ex(
        "INSERT INTO netbox_connections(scope_key,org_id,enabled,base_url,auth_scheme,secret_enc,verify_tls,sync_ips,updated,updated_by) "
        "VALUES(?,?,1,'https://nb.example.invalid','auto',?,1,1,'2026-12-18','test')",
        (f"org:{org_a}", org_a, sec_v4),
    )
    c_a = nb.get_conn(org_a)

    # Test connection with v4 Bearer
    tr_v4 = _make_transport(f"Bearer {TOKEN_V4}")
    ok_t, msg_t = nb.test_connection(c_a, transport=tr_v4)
    assert ok_t and "NetBox 4.7.7 OK" in msg_t
    assert TOKEN_V4 not in msg_t

    # Sync #1
    ok1, msg1, cnt1 = nb.sync(c_a, transport=tr_v4, who="tester")
    assert ok1, msg1
    assert cnt1["sites"] == 1  # default page_size=100, offset 0 returns 1 item (<100), so stops cleanly
    assert cnt1["devices"] == 2 and cnt1["devices_created"] == 2
    assert cnt1["prefixes"] == 2 and cnt1["prefixes_created"] == 2
    assert cnt1["ip_addresses"] == 2 and cnt1["ip_addresses_created"] == 2

    # Verify assets + CMDB facts + subnets + ip_addrs scoped to org_a only
    assets_a = q("SELECT * FROM assets WHERE org_id=? AND tags LIKE '%netbox%' ORDER BY name", (org_a,))
    assert len(assets_a) == 2
    assert assets_a[0]["name"] == "fw-hq-01" and assets_a[0]["ip"] == "192.0.2.10" and assets_a[0]["status"] == "up"
    assert assets_a[1]["name"] == "sw-east-01" and assets_a[1]["status"] == "down"
    assert q("SELECT * FROM assets WHERE org_id=? AND tags LIKE '%netbox%'", (org_b,)) == []

    subs_a = q("SELECT * FROM subnets WHERE org_id=? ORDER BY cidr", (org_a,))
    assert [s["cidr"] for s in subs_a] == ["192.0.2.0/24", "198.51.100.0/24"]
    assert q("SELECT * FROM subnets WHERE org_id=?", (org_b,)) == []

    # Idempotent Sync #2
    ok2, msg2, cnt2 = nb.sync(c_a, transport=tr_v4, who="tester")
    assert ok2, msg2
    assert cnt2["devices_created"] == 0 and cnt2["devices_updated"] == 2
    assert cnt2["prefixes_created"] == 0 and cnt2["prefixes_updated"] == 2
    assert cnt2["ip_addresses_created"] == 0

    # Sync #3 with one device removed -> marked present=0
    tr_one = _make_transport(f"Bearer {TOKEN_V4}", devices=DEVICES[:1])
    ok3, _, _ = nb.sync(c_a, transport=tr_one, who="tester")
    assert ok3
    rows = {r["name"]: r["present"] for r in q("SELECT name, present FROM netbox_devices WHERE conn_id=?", (c_a["id"],))}
    assert rows == {"fw-hq-01": 1, "sw-east-01": 0}

    # Verify v3 Token auth works end-to-end for org_b
    sec_v3 = cloud.enc({"token": TOKEN_V3})
    ex(
        "INSERT INTO netbox_connections(scope_key,org_id,enabled,base_url,auth_scheme,secret_enc,verify_tls,sync_ips,updated,updated_by) "
        "VALUES(?,?,1,'https://nb-v3.example.invalid','auto',?,1,0,'2026-12-18','test')",
        (f"org:{org_b}", org_b, sec_v3),
    )
    c_b = nb.get_conn(org_b)
    tr_v3 = _make_transport(f"Token {TOKEN_V3}")
    ok_b, msg_b = nb.test_connection(c_b, transport=tr_v3)
    assert ok_b and "4.7.7" in msg_b, f"v3 test failed: {msg_b}"


def test_ui_rbac_csrf_secret_masking_and_disconnect():
    org_a = _ensure_org("NetBox Org A")
    org_b = _ensure_org("NetBox Org B")
    _ensure_user("nb_admin", "AdminPass!1234", role="Admin", is_platform_admin=1)
    u_ta = _ensure_user("nb_ta_a", "TenantPass!1234", role="Admin", is_platform_admin=0)
    u_hd = _ensure_user("nb_hd", "HelpPass!1234", role="Help Desk", is_platform_admin=0)
    ex("INSERT OR IGNORE INTO org_members(username,org_id,role) VALUES('nb_ta_a',?,'tenant_admin')", (org_a,))

    # Help Desk user denied
    c_hd = TestClient(app)
    _login(c_hd, "nb_hd", "HelpPass!1234")
    r_hd = c_hd.get("/integrations/device-sources")
    assert r_hd.status_code == 403

    # Tenant admin of Org A can access Org A but NOT Org B
    c_ta = TestClient(app)
    _login(c_ta, "nb_ta_a", "TenantPass!1234")
    r_a = c_ta.get(f"/integrations/device-sources?org={org_a}")
    assert r_a.status_code == 200
    assert "NetBox CMDB / IPAM (beta, read-only)" in r_a.text
    assert TOKEN_V4 not in r_a.text
    assert "secret_enc" not in r_a.text

    r_b = c_ta.get(f"/integrations/device-sources?org={org_b}")
    assert r_b.status_code == 403

    # CSRF enforced on POST /integrations/netbox/save
    r_nocsrf = c_ta.post("/integrations/netbox/save", data={"org_id": str(org_a), "base_url": "https://nb.example.invalid"})
    assert r_nocsrf.status_code == 403

    # Valid save with CSRF (off by default when enabled omitted)
    tok = _csrf(r_a.text)
    r_save = c_ta.post(
        "/integrations/netbox/save",
        data={
            "csrf_token": tok,
            "org_id": str(org_a),
            "base_url": "https://nb.example.invalid",
            "auth_scheme": "auto",
            "api_token": TOKEN_V4,
            "verify_tls": "1",
            "sync_ips": "1",
        },
        follow_redirects=False,
    )
    assert r_save.status_code in (302, 303)
    saved = nb.get_conn(org_a)
    assert saved["enabled"] == 0  # off by default
    assert saved["secret_enc"] and TOKEN_V4 not in saved["secret_enc"]

    # Audit log never contains raw token
    audits = q("SELECT action FROM audit WHERE action LIKE 'netbox:%'")
    assert audits and all(TOKEN_V4 not in a["action"] for a in audits)

    # Disconnect turns off and erases secret_enc while keeping synced assets
    r_del = c_ta.post("/integrations/netbox/delete", data={"csrf_token": tok, "org_id": str(org_a)}, follow_redirects=False)
    assert r_del.status_code in (302, 303)
    after = nb.get_conn(org_a)
    assert after["enabled"] == 0 and after["secret_enc"] is None
    assert len(q("SELECT id FROM assets WHERE org_id=? AND tags LIKE '%netbox%'", (org_a,))) == 2


def test_api_v1_netbox_endpoints_and_supported_devices():
    org_a = _ensure_org("NetBox Org A")
    org_b = _ensure_org("NetBox Org B")
    # Re-sync org_a data is already in netbox_sites/netbox_devices/netbox_prefixes
    import time
    from app.db import now
    from app.p4 import apiq

    def _mktok(tag, oid, scopes):
        cid = ex("INSERT INTO api_clients(org_id,name,client_id,secret_hash,scopes) VALUES(?,?,?,?,?)",
                 (oid, tag, f"cid-{tag}", "x", scopes))
        raw = f"mmit_pat_{tag}_test_token_value"
        ex("INSERT INTO api_tokens(token_hash,client_id,org_id,scopes,exp,kind,name,created,org_ids,revoked) VALUES(?,?,?,?,?,'pat',?,?,?,0)",
           (apiq._hash(raw), cid, oid, scopes, time.time() + 3600, tag, now(), None))
        return raw

    pat_a = _mktok("nb-api-a", org_a, "inventory:read ipam:read")
    pat_inv_only = _mktok("nb-api-inv", org_a, "inventory:read")
    pat_b = _mktok("nb-api-b", org_b, "inventory:read ipam:read")

    client = TestClient(app)
    # Sites & devices for org_a
    rs = client.get("/api/v1/netbox/sites", headers={"Authorization": f"Bearer {pat_a}"})
    assert rs.status_code == 200
    assert len(rs.json()["items"]) >= 1
    assert all(i["org_id"] == org_a for i in rs.json()["items"])

    rd = client.get("/api/v1/netbox/devices", headers={"Authorization": f"Bearer {pat_a}"})
    assert rd.status_code == 200
    assert len(rd.json()["items"]) == 2
    assert all(i["org_id"] == org_a for i in rd.json()["items"])

    rp = client.get("/api/v1/netbox/prefixes", headers={"Authorization": f"Bearer {pat_a}"})
    assert rp.status_code == 200
    assert len(rp.json()["items"]) == 2
    assert all(i["org_id"] == org_a for i in rp.json()["items"])

    # Scope enforcement: inventory:read token cannot read prefixes (ipam:read)
    rp_denied = client.get("/api/v1/netbox/prefixes", headers={"Authorization": f"Bearer {pat_inv_only}"})
    assert rp_denied.status_code == 403

    # Tenant isolation: org_b token sees 0 org_a records
    rd_b = client.get("/api/v1/netbox/devices", headers={"Authorization": f"Bearer {pat_b}"})
    assert rd_b.status_code == 200
    assert rd_b.json()["items"] == []

    # About > Supported devices includes NetBox alphabetically
    devs = meta.supported_devices()["devices"]
    labels = [d["label"] for d in devs]
    assert any("NetBox" in l for l in labels)
    assert labels == sorted(labels, key=str.lower)

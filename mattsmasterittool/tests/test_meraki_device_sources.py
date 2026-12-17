"""Cisco Meraki card on Device sources (/integrations/device-sources), next to Catalyst Center, SD-WAN and Juniper Mist.
All 4 cards present; Meraki RBAC (tenant admin of that customer or global admin), CSRF on every Meraki POST, API key encrypted at
rest and never in HTML / audit / mk_log, base URL allow-list (Meraki regional HTTPS hosts only: non-HTTPS and other hosts refused),
tenant isolation, GET-only sync into the customer's assets, idempotent re-sync, old /integrations/meraki page 303-redirects to
Device sources, MODULES keeps servicenow last. Script style, own temp DB, local Dashboard API mock (tests/meraki_mock.py) on
127.0.0.1 only (MMIT_MERAKI_ALLOW_LOOPBACK=1), synthetic data only."""
import os, sys, tempfile, re
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT); sys.path.insert(0, os.path.join(ROOT, "tests"))
D = tempfile.mkdtemp(prefix="mmit-mkds-")
os.environ["ITOPS_DB"] = os.path.join(D, "itops.db"); os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ.pop("MMIT_E2E", None)
os.environ["MMIT_MERAKI_ALLOW_LOOPBACK"] = "1"
def ok(m): print("PASS", m)
from app.db import conn, SCHEMA, init2, init3, init4, ex, q, now, hashpw
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from fastapi.testclient import TestClient
from app.main import app
from app.p4 import meraki as mk, meraki_client as mc, MODULES
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
from app import cloud
from meraki_mock import MerakiMock

DS, OLD = "/integrations/device-sources", "/integrations/meraki"
assert MODULES[-1] == "servicenow", MODULES[-3:]
for m in ("cisco_dnac", "cisco_sdwan", "juniper_mist", "meraki"):
    assert m in MODULES and MODULES.index(m) < MODULES.index("servicenow"), m
ok("MODULES: cisco_dnac, cisco_sdwan, juniper_mist and meraki are all before servicenow, which stays last")

mock = MerakiMock(page_size=3); MURL = mock.start(); KEY = mock.key
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def ackall(cl):
    for path in ("/banner", "/banner/after"):
        m = re.search(r'name="csrf_token" value="([^"]+)"', cl.get(path + "?next=/").text)
        if m: cl.post(path + "/ack", data={"agree": "1", "next": "/", "csrf_token": m.group(1)})
def tok(cl):
    for _ in range(3):
        m = re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/").text)
        if m: return m.group(1)
        ackall(cl)
    raise AssertionError("no csrf token")
def post(cl, url, data=None, token=True):
    t = tok(cl) if token else ""
    return cl.post(url, data={**(data or {}), **({"csrf_token": t} if token else {})}, headers={"x-csrf-token": t} if token else {}, follow_redirects=False)
def loc_msg(r):
    import httpx
    return httpx.URL(r.headers.get("location", "")).params.get("msg", "") if r.status_code in (302, 303) else ""
def assets(oid): return q("SELECT COUNT(*) n FROM assets WHERE org_id=? AND tags LIKE '%meraki%'", (oid,), one=True)["n"]

RAN = False
with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as opa, TestClient(app) as aua, TestClient(app) as anon:
    for un, g, pa in (("padm", "Admin", 1), ("adm_a", "Network", 0), ("adm_b", "Network", 0), ("op_a", "Network", 0), ("aud_a", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Customer {n}", None, now())) for n in ("A", "B")}
    for un, o, role in (("adm_a", "A", "tenant_admin"), ("adm_b", "B", "tenant_admin"), ("op_a", "A", "operator"), ("aud_a", "A", "auditor")):
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], role))
    for c_, u_ in ((plat, "padm"), (ta, "adm_a"), (tb, "adm_b"), (opa, "op_a"), (aua, "aud_a")): login(c_, u_)

    t = ta.get(f"{DS}?org={O['A']}")
    assert t.status_code == 200, t.status_code
    ids = re.findall(r'id="source-([a-z]+)"', t.text)
    assert ids == ["dnac", "sdwan", "mist", "meraki"], ids
    for s in ("Catalyst Center", "SD-WAN", "Juniper Mist (read-only)", "Cisco Meraki (beta, read-only)", 'name="api_key"'): assert s in t.text, s
    assert plat.get(DS + "?org=0").status_code == 200 and 'id="source-meraki"' in plat.get(DS + "?org=0").text
    ok("Device sources shows all 4 cards in order: Catalyst Center, SD-WAN, Juniper Mist, Cisco Meraki")

    # old standalone page redirects (303) to the card, keeping the customer and the RBAC
    r = ta.get(f"{OLD}?org={O['A']}", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith(f"{DS}?org={O['A']}"), (r.status_code, r.headers.get("location"))
    r = ta.get(OLD, follow_redirects=False); assert r.status_code == 303 and r.headers["location"].startswith(DS)
    assert opa.get(OLD, follow_redirects=False).status_code == 403 and tb.get(f"{OLD}?org={O['A']}", follow_redirects=False).status_code == 403
    assert ta.get(OLD + "?org=0", follow_redirects=False).status_code == 403
    assert anon.get(OLD, follow_redirects=False).status_code in (303, 401, 403) and anon.get(OLD, follow_redirects=False).headers.get("location", "").startswith("/login")
    home = ta.get("/").text
    assert DS in home and f'href="{OLD}"' not in home
    ok("old /integrations/meraki 303-redirects to Device sources with the same RBAC; no separate Meraki menu link")

    # RBAC
    assert opa.get(DS).status_code == 403 and aua.get(DS).status_code == 403
    assert tb.get(f"{DS}?org={O['A']}").status_code == 403
    for path in ("/save", "/test", "/sync", "/delete", "/webhook/rotate"):
        for cl in (opa, aua, tb):
            assert post(cl, OLD + path, {"org_id": O["A"], "api_key": KEY, "base_url": MURL}).status_code == 403, (path, cl)
        assert post(ta, OLD + path, {"org_id": 0}).status_code == 403, path
        assert post(ta, OLD + path, {"org_id": O["B"]}).status_code == 403, path
        assert anon.post(OLD + path, data={"org_id": O["A"]}, follow_redirects=False).status_code in (303, 401, 403), path
    assert not q("SELECT 1 FROM mk_connections")
    ok("RBAC: operator, auditor, another customer's tenant admin and tenant admin on platform scope get 403 on every Meraki POST; nothing written")

    # CSRF
    for path in ("/save", "/test", "/sync", "/delete", "/webhook/rotate"):
        r = post(ta, OLD + path, {"org_id": O["A"], "api_key": KEY, "base_url": MURL}, token=False)
        assert r.status_code == 403, (path, r.status_code)
    assert not q("SELECT 1 FROM mk_connections")
    ok("CSRF: every Meraki POST without a token is refused (403) and writes nothing")

    # base URL policy
    for bad in ("https://evil.example.com/api/v1", "http://api.meraki.com/api/v1", "https://api.meraki.com.evil.io/api/v1",
                "https://169.254.169.254/api/v1", "file:///etc/passwd", "https://192.0.2.10/api/v1"):
        r = post(ta, OLD + "/save", {"org_id": O["A"], "enabled": "1", "base_url": bad, "api_key": KEY})
        assert r.status_code == 303 and "regional" in loc_msg(r), (bad, loc_msg(r))
    assert not q("SELECT 1 FROM mk_connections")
    ok("base URL: only the Meraki regional HTTPS API hosts are accepted (plain http, other hosts, link-local metadata and IP literals refused)")

    # save + encryption
    r = post(ta, OLD + "/save", {"org_id": O["A"], "enabled": "1", "base_url": MURL, "api_key": KEY, "status_minutes": "5", "inventory_minutes": "60"})
    assert r.status_code == 303 and r.headers["location"].startswith(f"{DS}?org={O['A']}") and "saved" in loc_msg(r), (r.status_code, r.headers.get("location"))
    row = q("SELECT * FROM mk_connections WHERE org_id=?", (O["A"],), one=True)
    assert row and row["enabled"] == 1 and row["secret_enc"] and KEY not in row["secret_enc"]
    assert cloud.dec(row["secret_enc"]).get("api_key") == KEY
    enc0 = row["secret_enc"]
    page = ta.get(f"{DS}?org={O['A']}").text
    assert KEY not in page and "leave blank to keep" in page and 'action="/integrations/meraki/test"' in page
    r = post(ta, OLD + "/save", {"org_id": O["A"], "enabled": "1", "base_url": MURL, "api_key": ""})
    assert q("SELECT secret_enc FROM mk_connections WHERE org_id=?", (O["A"],), one=True)["secret_enc"] == enc0
    ok("save returns to Device sources; API key encrypted at rest, never in the HTML, blank key on re-save keeps the stored ciphertext")

    r = post(ta, OLD + "/test", {"org_id": O["A"]}); assert "Test passed" in loc_msg(r) and "2 organization" in loc_msg(r), loc_msg(r)
    page = ta.get(f"{DS}?org={O['A']}").text; assert "Example Clinic" in page and "Example Retail" in page
    r = post(ta, OLD + "/save", {"org_id": O["A"], "enabled": "1", "base_url": MURL, "org_ids": ["100001"]})
    assert q("SELECT org_ids FROM mk_connections WHERE org_id=?", (O["A"],), one=True)["org_ids"] == "100001"
    ok("Test connection lists the key's organizations on the card; the organization picker is saved")

    mock.log.clear()
    r = post(ta, OLD + "/sync", {"org_id": O["A"]}); assert r.headers["location"].startswith(DS) and "Synced 1 org" in loc_msg(r), loc_msg(r)
    n1 = assets(O["A"]); assert n1 == 5, n1
    assert assets(O["B"]) == 0
    ids1 = sorted(x["id"] for x in q("SELECT id FROM assets WHERE org_id=? AND tags LIKE '%meraki%'", (O["A"],)))
    r = post(ta, OLD + "/sync", {"org_id": O["A"]}); assert "Synced 1 org" in loc_msg(r), loc_msg(r)
    ids2 = sorted(x["id"] for x in q("SELECT id FROM assets WHERE org_id=? AND tags LIKE '%meraki%'", (O["A"],)))
    assert ids1 == ids2 and assets(O["A"]) == n1
    assert mock.methods() == {"GET"}, mock.methods()
    page = ta.get(f"{DS}?org={O['A']}").text; assert "alpha-ap-1" in page and "MOCK-PSK" not in page
    assert "alpha-ap-1" not in tb.get(f"{DS}?org={O['B']}").text
    ok("Sync now: 5 devices into customer A's assets, re-sync idempotent (same asset ids), only GET sent to Meraki, B sees nothing of A")

    # tenant isolation the other way: B configures its own connection with the same mock
    r = post(tb, OLD + "/save", {"org_id": O["B"], "enabled": "1", "base_url": MURL, "api_key": KEY})
    assert "saved" in loc_msg(r), loc_msg(r)
    post(tb, OLD + "/test", {"org_id": O["B"]})
    post(tb, OLD + "/save", {"org_id": O["B"], "enabled": "1", "base_url": MURL, "org_ids": ["100002"]})
    r = post(tb, OLD + "/sync", {"org_id": O["B"]}); assert "Synced 1 org" in loc_msg(r), loc_msg(r)
    assert assets(O["B"]) == 1 and assets(O["A"]) == 5
    assert q("SELECT COUNT(*) n FROM mk_connections", one=True)["n"] == 2
    ok("tenant isolation: customer B has its own Meraki connection and assets; A's assets unchanged")

    au = "\n".join(x["action"] for x in q("SELECT action FROM audit WHERE action LIKE 'meraki:%'"))
    logs = "\n".join(str(tuple(x.values())) for x in q("SELECT * FROM mk_log"))
    assert au and KEY not in au and KEY not in logs
    ok("audit and mk_log never contain the API key")

    r = post(ta, OLD + "/delete", {"org_id": O["A"]}); assert "Disconnected" in loc_msg(r) and r.headers["location"].startswith(DS)
    row = q("SELECT enabled, secret_enc FROM mk_connections WHERE org_id=?", (O["A"],), one=True)
    assert row["enabled"] == 0 and row["secret_enc"] is None and assets(O["A"]) == 5
    assert q("SELECT secret_enc FROM mk_connections WHERE org_id=?", (O["B"],), one=True)["secret_enc"]
    ok("Disconnect turns A's connection off and erases A's API key (synced assets kept); B's connection untouched")
    RAN = True
mock.stop()
print("ALL MERAKI DEVICE SOURCES TESTS PASSED")
def test_meraki_device_sources_ran(): assert RAN

"""Juniper Mist read-only connector.
Token auth header, GET-only enforcement, /self org discovery, region / URL policy, AP / switch / gateway sync into the existing
asset list with site names, idempotent re-sync, manual fields kept, tenant isolation, org CA / SSL proxy / RADSec CA certificate
parsing (healthy / warning / critical / expired) into Expiring soon with tenant isolation and alerts, Device sources card, RBAC,
CSRF, encrypted token storage and no token leakage.
Script style, own temp DB, synthetic data only (192.0.2.x documentation addresses; fixtures follow the Mist OpenAPI 2611.1.5
schemas). Offline: every HTTP call goes to an in-process mock transport; sockets are blocked. Also collected by pytest."""
import os, sys, tempfile, re, json, socket, datetime as dt
D = tempfile.mkdtemp(prefix="mmit-mist-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)

def _no_net(*a, **k): raise AssertionError("network call in offline unit test")
socket.socket.connect = _no_net; socket.create_connection = _no_net
import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now, conn
from app import alerts, cloud
from app.p4 import juniper_mist as jm, certmon as cm
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
alerts._deliver = lambda *a, **k: None
def ok(m): print("PASS", m)

TOKEN = "mist-test-token-C3xyz"
ORG_M = "a97c1b22-a4e9-411e-9bfd-000000000001"
SITE1, SITE2 = "4ac1dcf4-9d8b-7211-65c4-000000000001", "4ac1dcf4-9d8b-7211-65c4-000000000002"

def mkcert(cn, issuer, days, ca=False):
    k = ec.generate_private_key(ec.SECP256R1())
    ik = ec.generate_private_key(ec.SECP256R1()) if issuer != cn else k
    now_ = dt.datetime.now(dt.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)])).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now_ - dt.timedelta(days=400))
         .not_valid_after(now_ + dt.timedelta(days=days, hours=2)).add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    return b.sign(ik, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()

CERT_DAYS = {"ca": 200, "ssl": 20, "radsec": 5}
PEMS = {"ca": mkcert("Mist Org CA", "Mist Org CA", CERT_DAYS["ca"], ca=True), "ssl": mkcert("ssl-proxy.example.com", "Mist Org CA", CERT_DAYS["ssl"]),
        "radsec": mkcert("RADSec CA", "RADSec CA", CERT_DAYS["radsec"], ca=True)}

SITES = [{"id": SITE1, "name": "HQ site", "org_id": ORG_M, "country_code": "US", "timezone": "UTC"},
         {"id": SITE2, "name": "Branch site", "org_id": ORG_M, "country_code": "US", "timezone": "UTC"}]
INVENTORY = [
    {"id": "00000000-0000-0000-1000-0200000000a1", "mac": "0200000000a1", "serial": "APSER-1", "model": "AP45", "name": "ap-hq-1", "type": "ap", "site_id": SITE1, "connected": True, "org_id": ORG_M},
    {"id": "00000000-0000-0000-1000-0200000000a2", "mac": "0200000000a2", "serial": "APSER-2", "model": "AP43", "hostname": "ap-br-2", "type": "ap", "site_id": SITE2, "connected": False, "org_id": ORG_M},
    {"id": "00000000-0000-0000-1000-0200000000b1", "mac": "0200000000b1", "serial": "SWSER-1", "model": "EX4100-48P", "name": "sw-hq-1", "type": "switch", "site_id": SITE1, "connected": True, "adopted": True, "org_id": ORG_M},
    {"id": "00000000-0000-0000-1000-0200000000c1", "mac": "0200000000c1", "serial": "GWSER-1", "model": "SRX320", "name": "gw-hq-1", "type": "gateway", "site_id": SITE1, "connected": True, "adopted": True, "org_id": ORG_M}]
STATS = [
    {"id": "00000000-0000-0000-1000-0200000000a1", "mac": "0200000000a1", "type": "ap", "status": "connected", "ip": "192.0.2.41", "version": "0.14.29313", "uptime": 86400, "site_id": SITE1},
    {"id": "00000000-0000-0000-1000-0200000000a2", "mac": "0200000000a2", "type": "ap", "status": "disconnected", "ip": "192.0.2.42", "version": "0.14.29313", "site_id": SITE2},
    {"mac": "0200000000b1", "type": "switch", "status": "connected", "ip": "192.0.2.43", "version": "23.4R1.9", "uptime": 500000, "site_id": SITE1, "serial": "SWSER-1"},
    {"mac": "0200000000c1", "type": "gateway", "status": "connected", "ip": "192.0.2.44", "version": "23.2R2.11", "site_id": SITE1, "serial": "GWSER-1"}]
SELF_ONE = {"email": "token@example.invalid", "privileges": [{"scope": "org", "role": "read", "org_id": ORG_M, "name": "Org", "org_name": "Org"}]}
CALLS, STATE = [], {"self": SELF_ONE}

def mock(req: httpx.Request):
    p = req.url.path; CALLS.append((req.method, p, req.headers.get("authorization")))
    if req.method != "GET": return httpx.Response(405, json={})
    if req.headers.get("authorization") != "Token " + TOKEN: return httpx.Response(401, json={"detail": "Invalid token"})
    if p == "/api/v1/self": return httpx.Response(200, json=STATE["self"])
    m = re.match(r"^/api/v1/orgs/([^/]+)/(.*)$", p)
    if not m: return httpx.Response(404, json={})
    org, rest = m.groups()
    if org != ORG_M: return httpx.Response(404, json={})
    if rest == "sites": return httpx.Response(200, json=SITES)
    if rest == "inventory": return httpx.Response(200, json=INVENTORY)
    if rest == "stats/devices":
        if req.url.params.get("type") != "all": return httpx.Response(200, json=[s for s in STATS if s["type"] == "ap"])
        return httpx.Response(200, json=STATS)
    if rest == "cert": return httpx.Response(200, json={"cert": PEMS["ca"]})
    if rest == "ssl_proxy_cert": return httpx.Response(200, json={"cert": PEMS["ssl"]})
    if rest == "setting": return httpx.Response(200, json={"cacerts": [PEMS["radsec"]], "org_id": ORG_M})
    return httpx.Response(404, json={})
TR = httpx.MockTransport(mock)

# ---------------- pure ----------------
assert jm.resolve_base("global01") == "https://api.mist.com" and jm.resolve_base("global02") == "https://api.gc1.mist.com"
assert jm.resolve_base("global03") == "https://api.ac2.mist.com" and jm.resolve_base("global04") == "https://api.gc2.mist.com"
assert jm.resolve_base("eu") == "https://api.eu.mist.com" and jm.resolve_base("apac") == "https://api.ac5.mist.com"
assert jm.resolve_base("custom", "mist.example.com/") == "https://mist.example.com"
for reg, u in (("custom", "http://mist.example.com"), ("custom", "https://169.254.169.254"), ("custom", "https://user:pw@mist.example.com"),
               ("custom", "https://mist.example.com/api"), ("custom", ""), ("mars", "")):
    try: jm.resolve_base(reg, u); raise AssertionError("accepted " + reg + " " + u)
    except ValueError: pass
ok("regions: six Mist clouds map to their API hosts; custom URL must be https, no credentials, no path, no link-local / metadata address")
da = jm.mist_assets(INVENTORY, SITES, STATS)
assert [d["type"] for d in da] == ["Access Point", "Access Point", "Switch", "Gateway"], [d["type"] for d in da]
assert [d["site"] for d in da] == ["HQ site", "Branch site", "HQ site", "HQ site"]
assert da[0]["ip"] == "192.0.2.41" and da[2]["os_version"] == "23.4R1.9" and da[3]["os_version"] == "23.2R2.11"
assert da[1]["status"] == "down" and da[1]["name"] == "ap-br-2" and all(d["vendor"] == "Juniper" for d in da)
assert da[0]["facts"]["mac"] == "02:00:00:00:00:a1"
ok("parsers: APs, switch and gateway normalized with site names, stats IP / firmware, status and MAC")
cr = jm.certificates({"cert": PEMS["ca"]}, {"cert": PEMS["ssl"]}, {"cacerts": [PEMS["radsec"]]})
assert [c["key"] for c in cr] == ["org-ca", "ssl-proxy", "radsec-ca-" + cr[2]["fingerprint"][:16]]
assert cr[0]["cn"] == "Mist Org CA" and cr[0]["issuer"] == "Mist Org CA" and cr[0]["role"] == "CA" and cr[1]["issuer"] == "Mist Org CA"
assert jm.certificates({"cert": "not a cert"}, {}, {"device_cert": {"key": "x"}}) == []
ok("certificates: org CA, SSL proxy and RADSec CA PEMs parsed (CN, issuer, expiry); junk ignored")

# ---------------- app ----------------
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

RAN = False
with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as opa, TestClient(app) as aua, TestClient(app) as anon:
    for un, g, pa in (("padm", "Admin", 1), ("adm_a", "Network", 0), ("adm_b", "Network", 0), ("op_a", "Network", 0), ("aud_a", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Customer {n}", None, now())) for n in ("A", "B")}
    for un, o, role in (("adm_a", "A", "tenant_admin"), ("adm_b", "B", "tenant_admin"), ("op_a", "A", "operator"), ("aud_a", "A", "auditor")):
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], role))
    # hand-entered asset in A with the switch serial: matched, manual model kept
    EX = ex("INSERT INTO assets(name,type,vendor,model,serial,org_id) VALUES(?,?,?,?,?,?)", ("sw-hq-manual", "Switch", "", "Manual model", "SWSER-1", O["A"]))
    # same serial in B must not be matched by A's sync
    XB = ex("INSERT INTO assets(name,type,vendor,serial,org_id) VALUES(?,?,?,?,?)", ("b-same-serial", "Access Point", "Juniper", "APSER-1", O["B"]))
    for c_, u_ in ((plat, "padm"), (ta, "adm_a"), (tb, "adm_b"), (opa, "op_a"), (aua, "aud_a")): login(c_, u_)

    t = ta.get(f"/integrations/device-sources?org={O['A']}")
    assert t.status_code == 200 and 'id="source-mist"' in t.text and "Juniper Mist (read-only)" in t.text
    assert 'id="source-dnac"' in t.text and 'id="source-sdwan"' in t.text and "api.gc2.mist.com" in t.text and 'name="api_token"' in t.text
    assert plat.get("/integrations/device-sources?org=0").status_code == 200
    ok("Device sources page shows the Juniper Mist (read-only) card next to Catalyst Center and SD-WAN")
    assert opa.get("/integrations/device-sources").status_code == 403 and aua.get("/integrations/device-sources").status_code == 403
    assert anon.get("/integrations/device-sources", follow_redirects=False).status_code in (303, 401, 403)
    assert tb.get(f"/integrations/device-sources?org={O['A']}").status_code == 403
    ok("Device sources page: operators, auditors, signed-out users and another customer's admin are refused")

    form = {"org_id": O["A"], "enabled": "1", "region": "global01", "mist_org_id": "", "api_token": TOKEN, "verify_tls": "1"}
    for cl in (opa, aua, tb):
        assert post(cl, "/integrations/mist/save", form).status_code == 403
    assert post(ta, "/integrations/mist/save", {**form, "org_id": 0}).status_code == 403
    assert post(anon, "/integrations/mist/save", form).status_code in (303, 401, 403)
    assert jm.get_conn(O["A"]) is None
    ok("RBAC: operators, auditors, another customer's admin and a tenant admin on the platform scope are refused; nothing saved")
    r = post(ta, "/integrations/mist/save", form, token=False)
    assert r.status_code in (400, 403) and jm.get_conn(O["A"]) is None
    for act in ("test", "sync", "delete"):
        assert post(ta, f"/integrations/mist/{act}", {"org_id": O["A"]}, token=False).status_code in (400, 403)
        assert post(tb, f"/integrations/mist/{act}", {"org_id": O["A"]}).status_code == 403
        assert post(opa, f"/integrations/mist/{act}", {"org_id": O["A"]}).status_code == 403
    ok("CSRF: save / test / sync / disconnect without a token are refused; other tenants and operators refused on every action")
    for bad in ({"region": "custom", "custom_url": "https://169.254.169.254"}, {"region": "custom", "custom_url": "http://mist.example.com"},
                {"region": "custom", "custom_url": "https://u:p@mist.example.com"}, {"region": "nope"}, {"mist_org_id": "../self"}):
        post(ta, "/integrations/mist/save", {**form, **bad}); assert jm.get_conn(O["A"]) is None, bad
    ok("SSRF / validation: bad custom URLs, unknown regions and bad organization IDs are refused on save")
    r = post(ta, "/integrations/mist/save", form); assert r.status_code == 303, r.status_code
    ca = jm.get_conn(O["A"])
    assert ca["org_id"] == O["A"] and ca["verify_tls"] == 1 and ca["enabled"] == 1 and ca["base_url"] == "https://api.mist.com"
    assert TOKEN not in (ca["secret_enc"] or "") and cloud.dec(ca["secret_enc"])["token"] == TOKEN
    with conn() as c: dump = "\n".join(c.iterdump())
    assert TOKEN not in dump
    assert TOKEN not in " ".join(x["action"] for x in q("SELECT action FROM audit"))
    t = ta.get(f"/integrations/device-sources?org={O['A']}").text
    assert TOKEN not in t and ca["secret_enc"] not in t and "saved (leave blank to keep)" in t
    ok("secrets: the API token is encrypted at rest (key ring), absent from the DB dump, audit log and page")
    post(ta, "/integrations/mist/save", {**form, "api_token": "", "region": "eu"})
    ca = jm.get_conn(O["A"]); assert cloud.dec(ca["secret_enc"])["token"] == TOKEN and ca["base_url"] == "https://api.eu.mist.com"
    post(ta, "/integrations/mist/save", {**form, "api_token": ""})
    ok("blank token on save keeps the stored token; region change saved")

    # auth + discovery
    with jm.MistClient("https://api.mist.com", TOKEN, transport=TR) as cl:
        assert cl.orgs() == [(ORG_M, "Org")]
        try: cl.get("/api/v1/../x")
        except jm.MistError: pass
    assert CALLS[-1][2] == "Token " + TOKEN and all(c[0] == "GET" for c in CALLS)
    try:
        with jm.MistClient("https://api.mist.com", "wrong-token-123", transport=TR) as cl: cl.me(); raise AssertionError("bad token accepted")
    except jm.MistError as e: assert e.status == 401 and "wrong-token-123" not in e.message
    with jm.MistClient("https://api.mist.com", TOKEN, transport=TR) as cl: assert TOKEN not in repr(cl)
    ok("auth: Authorization: Token header on GET /api/v1/self; org discovered from privileges; bad token refused without leaking it")
    ca = jm.get_conn(O["A"])
    okc, msg = jm.test_connection(ca, transport=TR); assert okc and "4 inventory device(s)" in msg and "found from the token" in msg, msg
    STATE["self"] = {"privileges": [{"scope": "org", "org_id": ORG_M, "name": "Org"}, {"scope": "org", "org_id": "a97c1b22-a4e9-411e-9bfd-000000000002", "name": "Org 2"}]}
    okc, msg = jm.test_connection(ca, transport=TR); assert not okc and "enter the Mist organization ID" in msg
    STATE["self"] = SELF_ONE
    ok("test connection: token with one org works without an org ID; a token with several orgs asks for the org ID")

    # sync
    CALLS.clear()
    okd, m, cnt = jm.sync(ca, transport=TR); assert okd, m
    assert cnt == {"seen": 4, "created": 3, "updated": 1, "certs": 3}, cnt
    rows = {r["serial"]: r for r in q("SELECT * FROM assets WHERE org_id=?", (O["A"],))}
    a1 = rows["APSER-1"]
    assert (a1["name"], a1["vendor"], a1["model"], a1["os_version"], a1["ip"], a1["site"], a1["status"], a1["type"]) == ("ap-hq-1", "Juniper", "AP45", "0.14.29313", "192.0.2.41", "HQ site", "up", "Access Point")
    assert rows["APSER-2"]["status"] == "down" and rows["APSER-2"]["site"] == "Branch site"
    assert rows["GWSER-1"]["type"] == "Gateway" and rows["GWSER-1"]["ip"] == "192.0.2.44" and "mist" in (a1["tags"] or "")
    sw = q("SELECT * FROM assets WHERE id=?", (EX,), one=True)
    assert sw["model"] == "Manual model" and sw["os_version"] == "23.4R1.9" and sw["site"] == "HQ site" and sw["vendor"] == "Juniper"
    assert q("SELECT org_id, ip FROM assets WHERE id=?", (XB,), one=True) == {"org_id": O["B"], "ip": None}
    assert q("SELECT v FROM cmdb_facts WHERE asset_id=? AND source='mist' AND k='mac'", (a1["id"],), one=True)["v"] == "02:00:00:00:00:a1"
    assert jm.get_conn(O["A"])["mist_org_id"] == ORG_M
    ok("sync: APs, switch and gateway land in customer A's asset list with site names; matched on serial inside A only; manual model kept")
    n_before = q("SELECT COUNT(*) n FROM assets", one=True)["n"]
    ca = jm.get_conn(O["A"]); okd, m, cnt = jm.sync(ca, transport=TR)
    assert okd and cnt["created"] == 0 and q("SELECT COUNT(*) n FROM assets", one=True)["n"] == n_before
    assert q("SELECT COUNT(*) n FROM certs WHERE source='mist'", one=True)["n"] == 3
    assert q("SELECT model FROM assets WHERE id=?", (EX,), one=True)["model"] == "Manual model"
    ok("re-sync is idempotent (assets and certificates), manual model still kept")
    bad = [c for c in CALLS if c[0] != "GET"]; assert not bad, bad
    assert any(c[1].endswith("/stats/devices") for c in CALLS)
    ok("read-only: every request sent to Mist is a GET")

    # certs -> Expiring soon
    certs = q("SELECT * FROM certs WHERE source='mist'")
    assert len(certs) == 3 and all(r["org_id"] == O["A"] for r in certs)
    items = {i["name"]: i for i in cm.expiring_items() if i["name"].startswith("Mist ")}
    st = {k: v["status"] for k, v in items.items()}
    assert st == {"Mist organization CA Mist Org CA": "healthy", "Mist SSL proxy certificate ssl-proxy.example.com": "warning", "Mist RADSec CA RADSec CA": "critical"}, st
    cm.expiry_check()
    t = ta.get("/certmon/expiring").text
    assert "Mist SSL proxy certificate ssl-proxy.example.com" in t and "Mist RADSec CA RADSec CA" in t
    assert "Mist " not in tb.get("/certmon/expiring").text
    ok("Mist certificates appear in Expiring soon (healthy / warning / critical), only for their customer")
    al = q("SELECT kind, org_id FROM alerts WHERE kind IN ('CERT_EXPIRING','CERT_EXPIRED') AND message LIKE '%Mist %'")
    assert al and all(a["org_id"] == O["A"] for a in al), al
    ok("Mist certificate expiry raises the normal certificate alerts, owned by customer A")
    PEMS["radsec"] = mkcert("RADSec CA", "RADSec CA", -3, ca=True); PEMS["ca"] = mkcert("Mist Org CA", "Mist Org CA", 6, ca=True)
    jm.sync(jm.get_conn(O["A"]), transport=TR)
    st = {i["name"]: i["status"] for i in cm.expiring_items() if i["name"].startswith("Mist ")}
    assert st["Mist RADSec CA RADSec CA"] == "expired" and st["Mist organization CA Mist Org CA"] == "critical", st
    assert q("SELECT COUNT(*) n FROM certs WHERE source='mist'", one=True)["n"] == 3
    cm.expiry_check()
    assert q("SELECT COUNT(*) n FROM alerts WHERE kind='CERT_EXPIRED' AND message LIKE '%Mist RADSec%'", one=True)["n"] >= 1
    ok("expired certificate updates the same row (expired status) and raises CERT_EXPIRED")

    # tenant isolation: B syncs the same Mist org; its own assets only
    post(tb, "/integrations/mist/save", {**form, "org_id": O["B"], "mist_org_id": ORG_M})
    cb = jm.get_conn(O["B"]); assert cb and cb["org_id"] == O["B"]
    na = q("SELECT COUNT(*) n FROM assets WHERE org_id=?", (O["A"],), one=True)["n"]
    okd, m, cnt = jm.sync(cb, transport=TR); assert okd and cnt["seen"] == 4, m
    assert q("SELECT COUNT(*) n FROM assets WHERE org_id=?", (O["B"],), one=True)["n"] == 4      # b-same-serial matched APSER-1 in B; three new
    assert q("SELECT COUNT(*) n FROM assets WHERE org_id=?", (O["A"],), one=True)["n"] == na
    assert q("SELECT COUNT(*) n FROM certs WHERE source='mist' AND org_id=?", (O["B"],), one=True)["n"] == 3
    assert q("SELECT COUNT(*) n FROM certs WHERE source='mist' AND org_id=?", (O["A"],), one=True)["n"] == 3
    assert "Mist " in tb.get("/certmon/expiring").text
    ok("tenant isolation: customer B's sync only touches B's assets and certificates, even with the same serials and Mist org")

    # errors
    def boom(req): raise httpx.ConnectError("down")
    okd, m, cnt = jm.sync(jm.get_conn(O["A"]), transport=httpx.MockTransport(boom)); assert not okd and "unreachable" in m
    def redir(req): return httpx.Response(302, headers={"location": "https://evil.example/"})
    okd, m, cnt = jm.sync(jm.get_conn(O["A"]), transport=httpx.MockTransport(redir)); assert not okd and "redirect" in m
    assert q("SELECT COUNT(*) n FROM assets", one=True)["n"] == na + 4
    ok("errors: unreachable Mist and redirects are reported, nothing changed")
    post(ta, "/integrations/mist/test", {"org_id": O["A"]})   # real network blocked -> failure recorded, no crash
    assert jm.get_conn(O["A"])["last_test_ok"] == 0
    t = ta.get(f"/integrations/device-sources?org={O['A']}").text
    assert "failed" in t and TOKEN not in t

    # disconnect
    post(ta, "/integrations/mist/delete", {"org_id": O["A"]})
    c2 = jm.get_conn(O["A"]); assert c2["enabled"] == 0 and not c2["secret_enc"]
    assert q("SELECT COUNT(*) n FROM assets WHERE org_id=?", (O["A"],), one=True)["n"] == na
    ok("disconnect erases the stored API token and keeps synced assets")
    RAN = True

def test_juniper_mist_ran(): assert RAN
import shutil; shutil.rmtree(D, ignore_errors=True)
print("ALL JUNIPER MIST TESTS PASSED")

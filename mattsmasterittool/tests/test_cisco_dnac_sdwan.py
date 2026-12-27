"""Cisco Catalyst Center and Cisco SD-WAN (vManage) read-only connectors.
Auth (Catalyst Center token; SD-WAN session + XSRF), device sync into the existing asset list, idempotent re-sync, tenant isolation,
error handling, SD-WAN certificate expiry in Expiring soon (warning / critical / expired) with tenant isolation, RBAC, CSRF,
encrypted secret storage, no secret leakage, URL policy (SSRF) and read-only enforcement.
Script style, own temp DB, synthetic data only (192.0.2.x documentation addresses). Offline: every HTTP call goes to an in-process
mock transport; sockets are blocked. Also collected by pytest."""
import os, sys, tempfile, re, json, socket, datetime as dt
D = tempfile.mkdtemp(prefix="mmit-cisco-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ["MMIT_CISCO_ALLOW_LOOPBACK"] = "1"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)

def _no_net(*a, **k): raise AssertionError("network call in offline unit test")
socket.socket.connect = _no_net; socket.create_connection = _no_net
import httpx
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now, conn
from app import alerts, cloud
from app.p4 import cisco_dnac as cd, cisco_sdwan as sd, certmon as cm
from app.p4 import mfa as _mfa; _mfa.user_needs_mfa_enroll = lambda u: False
alerts._deliver = lambda *a, **k: None
def ok(m): print("PASS", m)

PW_DNAC, PW_SDWAN = "dnac-secret-A1!", "sdwan-secret-B2!"
CALLS = []
DNAC_DEVICES = [
    {"id": "cc-1", "hostname": "sw-a1", "family": "Switches and Hubs", "type": "Cisco Catalyst 9000", "platformId": "C9KV-UADP-8P", "serialNumber": "SER-A1", "macAddress": "00:00:5e:00:53:01", "managementIpAddress": "192.0.2.21", "softwareVersion": "17.12.1", "reachabilityStatus": "Reachable", "role": "ACCESS"},
    {"id": "cc-2", "hostname": "rtr-a1", "family": "Routers", "platformId": "C8000V", "serialNumber": "SER-A2", "managementIpAddress": "192.0.2.22", "softwareVersion": "17.9.4", "reachabilityStatus": "Unreachable", "role": "BORDER ROUTER"},
    {"id": "cc-3", "hostname": "sw-a2", "family": "Switches and Hubs", "platformId": "C9300", "serialNumber": "SER-A3", "managementIpAddress": "192.0.2.23", "softwareVersion": "17.12.1", "reachabilityStatus": "Reachable"}]
IFACES = [{"deviceId": "cc-1", "status": "up", "adminStatus": "UP"}] * 3 + [{"deviceId": "cc-1", "status": "down", "adminStatus": "UP"}]
COMP = [{"deviceUuid": "cc-1", "complianceStatus": "COMPLIANT"}]

def ms(days): return int((dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days, hours=2)).timestamp() * 1000)
SD_DEVICES = [
    {"uuid": "sd-vm", "host-name": "vmanage-1", "device-type": "vmanage", "device-model": "vmanage", "system-ip": "192.0.2.31", "reachability": "reachable", "version": "20.18.2", "board-serial": "SDSER-VM"},
    {"uuid": "sd-vs", "host-name": "vsmart-1", "device-type": "vsmart", "device-model": "vsmart", "system-ip": "192.0.2.32", "reachability": "reachable", "version": "20.18.2", "board-serial": "SDSER-VS"},
    {"uuid": "sd-e1", "host-name": "edge-a1", "device-type": "vedge", "device-model": "vedge-C8000V", "system-ip": "192.0.2.33", "reachability": "reachable", "version": "17.18.1", "board-serial": "SDSER-E1", "site-id": "10"},
    {"uuid": "sd-e2", "host-name": "edge-a2", "device-type": "vedge", "device-model": "vedge-C8000V", "system-ip": "192.0.2.34", "reachability": "unreachable", "version": "17.18.1", "board-serial": "SDSER-E2", "site-id": "20"}]
SD_CERTS = {"sd-vm": 200, "sd-vs": 20, "sd-e1": 5, "sd-e2": -3}

def mock(req: httpx.Request):
    p = req.url.path; CALLS.append((req.method, p))
    if p == "/dna/system/api/v1/auth/token":
        import base64
        if req.headers.get("authorization") != "Basic " + base64.b64encode(b"admin:" + PW_DNAC.encode()).decode(): return httpx.Response(401, json={})
        return httpx.Response(200, json={"Token": "tok-dnac-xyz"})
    if p.startswith("/dna/intent/"):
        if req.headers.get("x-auth-token") != "tok-dnac-xyz": return httpx.Response(401, json={})
        data = {"/dna/intent/api/v1/network-device": DNAC_DEVICES, "/dna/intent/api/v1/site": [{"name": "Global"}],
                "/dna/intent/api/v1/interface": IFACES, "/dna/intent/api/v1/compliance": COMP}.get(p)
        return httpx.Response(200, json={"response": data}) if data is not None else httpx.Response(404, json={})
    if p == "/j_security_check":
        from urllib.parse import parse_qs; f = {k: v[0] for k, v in parse_qs(req.content.decode()).items()}
        if f.get("j_password") != PW_SDWAN or f.get("j_username") != "admin": return httpx.Response(200, text="<html>Login</html>")
        return httpx.Response(200, text="", headers={"set-cookie": "JSESSIONID=sess123; Path=/"})
    if "JSESSIONID=sess123" not in req.headers.get("cookie", ""): return httpx.Response(200, text="<html>login</html>")
    if p == "/dataservice/client/token": return httpx.Response(200, text="xsrf-token-1")
    if req.headers.get("x-xsrf-token") != "xsrf-token-1": return httpx.Response(403, json={})
    if p == "/dataservice/device": return httpx.Response(200, json={"data": SD_DEVICES})
    if p == "/dataservice/system/device/controllers": return httpx.Response(200, json={"data": SD_DEVICES[:2]})
    if p == "/dataservice/system/device/vedges": return httpx.Response(200, json={"data": SD_DEVICES[2:]})
    if p == "/dataservice/template/device": return httpx.Response(200, json={"data": [{}] * 3})
    if p == "/dataservice/template/feature": return httpx.Response(200, json={"data": [{}] * 7})
    if p == "/dataservice/certificate/data/controller/list":
        return httpx.Response(200, json={"data": [{"uuid": d["uuid"], "host-name": d["host-name"], "deviceType": d["device-type"], "expirationDateLong": ms(SD_CERTS[d["uuid"]]), "vedgeCertificateState": "certinstalled"} for d in SD_DEVICES[:2]]})
    if p == "/dataservice/certificate/data/vedge/list":
        return httpx.Response(200, json={"data": [{"uuid": d["uuid"], "host-name": d["host-name"], "expirationDate": str(ms(SD_CERTS[d["uuid"]])), "vedgeCertificateState": "certinstalled"} for d in SD_DEVICES[2:]]})
    if p == "/dataservice/certificate/stats/summary": return httpx.Response(200, json={"data": []})
    return httpx.Response(404, json={})
TR = httpx.MockTransport(mock)

# ---------------- pure ----------------
for u in ("http://controller.example.com", "https://169.254.169.254", "https://user:pw@host.example.com", "https://host.example.com/dna", "ftp://h", "https://0.0.0.0", ""):
    try: cd.normalize_base(u); raise AssertionError("accepted " + u)
    except ValueError: pass
assert cd.normalize_base("controller.example.com/") == "https://controller.example.com" and cd.normalize_base("https://192.0.2.5:8443") == "https://192.0.2.5:8443"
ok("URL policy: https only, no credentials in the URL, no path, link-local / metadata and unspecified addresses refused")
assert sd.parse_expiry(ms(10))[:4] == str((dt.date.today() + dt.timedelta(days=10)).year) and sd.parse_expiry("2030-01-02T03:04:05Z") == "2030-01-02 03:04:05"
assert sd.parse_expiry("Jan 05 10:00:00 2031 GMT") == "2031-01-05 10:00:00" and sd.parse_expiry("") is None and sd.parse_expiry("garbage") is None
ok("SD-WAN expiry parsing: epoch milliseconds, ISO and vManage text dates")
da = cd.dnac_assets(DNAC_DEVICES, [], IFACES, COMP)
assert [d["type"] for d in da] == ["Switch", "Router", "Switch"] and da[0]["facts"]["compliance"] == "COMPLIANT" and da[0]["ifaces"] == [3, 1]
assert da[1]["status"] == "down" and da[0]["vendor"] == "Cisco"
sa = sd.sdwan_assets(SD_DEVICES)
assert [d["type"] for d in sa] == ["Controller", "Controller", "Router", "Router"] and sa[3]["status"] == "down" and sa[2]["site"] == "site 10"
ok("parsers: Catalyst Center and SD-WAN devices normalized (type, vendor, status, interface counts, compliance)")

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
with TestClient(app) as plat, TestClient(app) as ta, TestClient(app) as tb, TestClient(app) as opa, TestClient(app) as anon:
    for un, g, pa in (("padm", "Admin", 1), ("adm_a", "Network", 0), ("adm_b", "Network", 0), ("op_a", "Network", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Customer {n}", None, now())) for n in ("A", "B")}
    for un, o, role in (("adm_a", "A", "tenant_admin"), ("adm_b", "B", "tenant_admin"), ("op_a", "A", "operator")):
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (un, O[o], role))
    # an existing hand-entered asset in A with the same serial as a Catalyst Center switch: matched, manual model kept
    EX = ex("INSERT INTO assets(name,type,vendor,model,serial,org_id) VALUES(?,?,?,?,?,?)", ("sw-a2-manual", "Switch", "", "Manual model", "SER-A3", O["A"]))
    # same serial in B must not be matched by A's sync
    XB = ex("INSERT INTO assets(name,type,vendor,serial,org_id) VALUES(?,?,?,?,?)", ("b-same-serial", "Switch", "Cisco", "SER-A1", O["B"]))
    for c_, u_ in ((plat, "padm"), (ta, "adm_a"), (tb, "adm_b"), (opa, "op_a")): login(c_, u_)

    t = ta.get(f"/integrations/device-sources?org={O['A']}")
    assert t.status_code == 200 and 'id="source-dnac"' in t.text and 'id="source-sdwan"' in t.text and "Cisco SD-WAN (vManage)" in t.text
    sn = ta.get(f"/integrations/servicenow?org={O['A']}")
    assert sn.status_code == 200 and "integrations/cisco/" not in sn.text and "Catalyst Center" not in sn.text
    ok("settings: the Cisco connectors are on the Device sources page; the External ticket sync page no longer shows them")
    assert opa.get("/integrations/device-sources").status_code == 403 and anon.get("/integrations/device-sources", follow_redirects=False).status_code in (303, 401, 403)
    assert tb.get(f"/integrations/device-sources?org={O['A']}").status_code == 403
    ok("Device sources page: operators, signed-out users and another customer's admin are refused")

    # RBAC / CSRF
    form = {"org_id": O["A"], "enabled": "1", "base_url": "https://192.0.2.100", "username": "admin", "password": PW_DNAC, "verify_tls": "1"}
    assert post(opa, "/integrations/cisco/dnac/save", form).status_code == 403
    assert post(tb, "/integrations/cisco/dnac/save", form).status_code == 403
    assert post(ta, "/integrations/cisco/dnac/save", {**form, "org_id": 0}).status_code == 403
    assert post(anon, "/integrations/cisco/dnac/save", form).status_code in (303, 401, 403)
    assert cd.get_conn("dnac", O["A"]) is None
    ok("RBAC: operators, another customer's admin and a tenant admin on the platform scope are refused; nothing saved")
    r = post(ta, "/integrations/cisco/dnac/save", form, token=False)
    assert r.status_code in (400, 403) and cd.get_conn("dnac", O["A"]) is None
    for act in ("test", "sync", "delete"):
        assert post(ta, f"/integrations/cisco/dnac/{act}", {"org_id": O["A"]}, token=False).status_code in (400, 403)
    ok("CSRF: save / test / sync / disconnect without a token are refused")
    r = post(ta, "/integrations/cisco/dnac/save", {**form, "base_url": "https://169.254.169.254"}); assert cd.get_conn("dnac", O["A"]) is None
    r = post(ta, "/integrations/cisco/dnac/save", {**form, "base_url": "http://controller.example.com"}); assert cd.get_conn("dnac", O["A"]) is None
    ok("SSRF: bad server URLs are refused on save")
    r = post(ta, "/integrations/cisco/dnac/save", form); assert r.status_code == 303, r.status_code
    r = post(ta, "/integrations/cisco/sdwan/save", {**form, "base_url": "https://192.0.2.101", "password": PW_SDWAN}); assert r.status_code == 303
    ca, cs_ = cd.get_conn("dnac", O["A"]), cd.get_conn("sdwan", O["A"])
    assert ca["org_id"] == O["A"] and ca["verify_tls"] == 1 and ca["enabled"] == 1
    assert PW_DNAC not in (ca["secret_enc"] or "") and PW_SDWAN not in (cs_["secret_enc"] or "") and cloud.dec(ca["secret_enc"])["password"] == PW_DNAC
    with conn() as c:
        dump = "\n".join(c.iterdump())
    assert PW_DNAC not in dump and PW_SDWAN not in dump
    aud = " ".join(x["action"] for x in q("SELECT action FROM audit"))
    assert PW_DNAC not in aud and PW_SDWAN not in aud
    t = ta.get(f"/integrations/device-sources?org={O['A']}").text
    assert PW_DNAC not in t and PW_SDWAN not in t and ca["secret_enc"] not in t and "saved (leave blank to keep)" in t
    ok("secrets: passwords are encrypted at rest (key ring), absent from the DB dump, audit log and page")
    post(ta, "/integrations/cisco/dnac/save", {**form, "password": ""})
    assert cloud.dec(cd.get_conn("dnac", O["A"])["secret_enc"])["password"] == PW_DNAC; ok("blank password on save keeps the stored password")
    ca = cd.get_conn("dnac", O["A"]); cs_ = cd.get_conn("sdwan", O["A"])

    # auth
    with cd.DnacClient("https://192.0.2.100", "admin", PW_DNAC, transport=TR) as cl: cl.login(); assert cl.token == "tok-dnac-xyz"
    try:
        with cd.DnacClient("https://192.0.2.100", "admin", "wrong-pass", transport=TR) as cl: cl.login(); raise AssertionError("bad login accepted")
    except cd.CiscoError as e: assert e.status == 401 and "wrong-pass" not in e.message
    ok("Catalyst Center auth: token login, bad password refused")
    with sd.VManageClient("https://192.0.2.101", "admin", PW_SDWAN, transport=TR) as cl: cl.login(); assert cl.xsrf == "xsrf-token-1" and len(cl.devices()) == 4
    try:
        with sd.VManageClient("https://192.0.2.101", "admin", "wrong-pass", transport=TR) as cl: cl.login(); raise AssertionError("bad login accepted")
    except cd.CiscoError as e: assert e.status == 401
    ok("SD-WAN auth: session cookie + XSRF token; a login page answer is treated as a refused login")

    # read-only: every call other than the two logins is GET
    CALLS.clear()

    # sync
    okd, m, cnt = cd.sync(ca, transport=TR); assert okd, m
    assert cnt == {"seen": 3, "created": 2, "updated": 1, "certs": 0}, cnt
    rows = {r["name"]: r for r in q("SELECT * FROM assets WHERE org_id=?", (O["A"],))}
    a1 = rows["sw-a1"]
    assert (a1["vendor"], a1["model"], a1["os_version"], a1["ip"], a1["serial"], a1["status"], a1["type"]) == ("Cisco", "C9KV-UADP-8P", "17.12.1", "192.0.2.21", "SER-A1", "up", "Switch")
    assert rows["rtr-a1"]["status"] == "down" and "catalyst-center" in (a1["tags"] or "")
    assert q("SELECT model FROM assets WHERE id=?", (EX,), one=True)["model"] == "Manual model"
    assert q("SELECT org_id, vendor FROM assets WHERE id=?", (XB,), one=True) == {"org_id": O["B"], "vendor": "Cisco"} and q("SELECT COUNT(*) n FROM assets WHERE org_id=?", (O["B"],), one=True)["n"] == 1
    assert q("SELECT v FROM cmdb_facts WHERE asset_id=? AND source='catalyst-center' AND k='compliance'", (a1["id"],), one=True)["v"] == "COMPLIANT"
    ok("Catalyst Center sync: devices land in the existing asset list of customer A; matched on serial inside A only; manual model kept")
    n_before = q("SELECT COUNT(*) n FROM assets", one=True)["n"]
    okd, m, cnt = cd.sync(ca, transport=TR); assert okd and cnt["created"] == 0 and q("SELECT COUNT(*) n FROM assets", one=True)["n"] == n_before
    ok("Catalyst Center re-sync is idempotent (no duplicate assets)")

    okd, m, cnt = cd.sync(cs_, transport=TR); assert okd, m
    assert cnt["seen"] == 4 and cnt["created"] == 4 and cnt["certs"] == 4, cnt
    srows = {r["name"]: r for r in q("SELECT * FROM assets WHERE org_id=? AND tags LIKE '%sdwan%'", (O["A"],))}
    assert srows["vmanage-1"]["type"] == "Controller" and srows["edge-a1"]["type"] == "Router" and srows["edge-a2"]["status"] == "down"
    assert srows["edge-a1"]["serial"] == "SDSER-E1" and srows["edge-a1"]["os_version"] == "17.18.1" and srows["edge-a1"]["vendor"] == "Cisco"
    assert json.loads(cd.get_conn("sdwan", O["A"])["summary"])["feature_templates"] == 7
    ok("SD-WAN sync: controllers and WAN edges land in customer A's asset list; template counts recorded")
    n_before = q("SELECT COUNT(*) n FROM assets", one=True)["n"]; cd.sync(cs_, transport=TR)
    assert q("SELECT COUNT(*) n FROM assets", one=True)["n"] == n_before and q("SELECT COUNT(*) n FROM certs WHERE source='sdwan'", one=True)["n"] == 4
    ok("SD-WAN re-sync is idempotent (assets and certificates)")
    bad = [m for m in CALLS if m[0] != "GET" and m[1] not in ("/dna/system/api/v1/auth/token", "/j_security_check")]
    assert not bad, bad; ok("read-only: the only non-GET calls are the two login requests")

    # certs -> Expiring soon
    certs = {r["name"]: r for r in q("SELECT * FROM certs WHERE source='sdwan'")}
    assert len(certs) == 4 and all(r["org_id"] == O["A"] and r["asset_id"] for r in certs.values())
    items = {i["name"]: i for i in cm.expiring_items() if i["name"].startswith("SD-WAN certificate")}
    st = {k.replace("SD-WAN certificate ", ""): v["status"] for k, v in items.items()}
    assert st == {"vmanage-1": "healthy", "vsmart-1": "warning", "edge-a1": "critical", "edge-a2": "expired"}, st
    cm.expiry_check()
    t = ta.get("/certmon/expiring").text
    assert "SD-WAN certificate edge-a2" in t and "SD-WAN certificate vsmart-1" in t
    t = tb.get("/certmon/expiring").text; assert "SD-WAN certificate" not in t
    ok("SD-WAN certificates appear in Expiring soon with healthy / warning / critical / expired status, only for their customer")
    al = q("SELECT kind, org_id FROM alerts WHERE kind IN ('CERT_EXPIRING','CERT_EXPIRED') AND message LIKE '%SD-WAN certificate%'")
    assert al and all(a["org_id"] == O["A"] for a in al), al
    ok("SD-WAN certificate expiry raises the normal certificate alerts, owned by customer A")
    SD_CERTS["sd-e2"] = 300; cd.sync(cs_, transport=TR)
    assert {i["name"]: i["status"] for i in cm.expiring_items()}["SD-WAN certificate edge-a2"] == "healthy"
    ok("renewed SD-WAN certificate updates the same row")

    # tenant isolation of settings and mappings
    assert cd.get_conn("dnac", O["B"]) is None
    assert tb.get(f"/integrations/device-sources?org={O['A']}").status_code == 403 and "192.0.2.100" not in tb.get(f"/integrations/device-sources?org={O['B']}").text
    post(tb, "/integrations/cisco/dnac/save", {"org_id": O["B"], "enabled": "1", "base_url": "https://192.0.2.102", "username": "admin", "password": PW_DNAC, "verify_tls": "1"})
    cb = cd.get_conn("dnac", O["B"]); assert cb and cb["org_id"] == O["B"]
    okd, m, cnt = cd.sync(cb, transport=TR); assert okd and cnt["seen"] == 3
    assert q("SELECT COUNT(*) n FROM assets WHERE org_id=?", (O["B"],), one=True)["n"] == 3      # b-same-serial matched SER-A1 in B; two new
    assert q("SELECT COUNT(*) n FROM assets WHERE org_id=?", (O["A"],), one=True)["n"] == n_before - 1
    ok("tenant isolation: customer B's sync only touches B's assets, even with the same serials")

    # errors
    def boom(req): raise httpx.ConnectError("down")
    okd, m, cnt = cd.sync(ca, transport=httpx.MockTransport(boom)); assert not okd and "unreachable" in m
    assert q("SELECT COUNT(*) n FROM assets", one=True)["n"] == n_before - 1 + 3
    def redir(req): return httpx.Response(302, headers={"location": "https://evil.example/"})
    okd, m, cnt = cd.sync(cs_, transport=httpx.MockTransport(redir)); assert not okd and "redirect" in m
    ok("errors: unreachable controller and redirects are reported, nothing changed")
    post(ta, "/integrations/cisco/sdwan/test", {"org_id": O["A"]})   # real network blocked -> failure recorded, no crash
    assert cd.get_conn("sdwan", O["A"])["last_test_ok"] == 0

    # disconnect
    post(ta, "/integrations/cisco/dnac/delete", {"org_id": O["A"]})
    c2 = cd.get_conn("dnac", O["A"]); assert c2["enabled"] == 0 and not c2["secret_enc"]
    assert q("SELECT COUNT(*) n FROM assets WHERE org_id=?", (O["A"],), one=True)["n"] == n_before - 1
    ok("disconnect erases the stored password and keeps synced assets")
    RAN = True

def test_cisco_dnac_sdwan_ran(): assert RAN
print("ALL CISCO DNAC / SD-WAN TESTS PASSED")

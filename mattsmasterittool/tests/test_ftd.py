"""Cisco FTD via FDM REST: token session (revoked), flattened export, FTD rules, provenance gate, vendor detection, backup fetch. No network."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-ftd-"), "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.db import conn, SCHEMA, init2, init3, init4, ex, q, hashpw, now
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
with conn() as c:
    if "vrf" not in {r[1] for r in c.execute("PRAGMA table_info(subnets)")}: c.execute("ALTER TABLE subnets ADD COLUMN vrf TEXT DEFAULT 'global'")
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
ex("INSERT INTO users(username,pw_hash,name,email,groups) VALUES(?,?,?,?,?)", ("admin", hashpw("AdminPass1234!"), "A", "a@e", "Admin"))
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
import app.main  # break netcfg↔main↔cfgcopy cycle during init13
from app.p4 import init13; init13()
from app.p4 import tenancy as ten, licenses as lic
ten.migrate(); lic.migrate(); lic.migrate()
import json, httpx
from app.p4 import ftd, netcfg as N
from app import scanner, agentless
from app.compliance.evaluate import evaluate_vendor_config
def ok(m): print("PASS", m)
CALLS = []; STATE = {"revoked": 0, "bad": False}
GOOD = {
 "/operational/systeminfo/default": {"softwareVersion": "7.4.2-172", "platformModel": "Cisco Firepower Threat Defense for VMware", "serialNumber": "SN1"},
 "/devicesettings/default/devicehostnames": {"items": [{"hostname": "edge-ftd", "id": "x", "links": {"self": "u"}, "version": "v1"}]},
 "/devicesettings/default/ntp": {"items": [{"enabled": True, "ntpServers": ["ntp1.example"], "id": "n"}]},
 "/devicesettings/default/timezonesettings": {"items": [{"timeZoneObject": {"name": "America/Chicago", "type": "timezoneobject"}}]},
 "/devicesettings/default/logsettings": {"items": [{"syslogServerLogFilter": {"dataLogging": {"loggingEnabled": True, "syslogServers": [{"name": "log1", "type": "syslogserver"}]}}}]},
 "/devicesettings/default/httpaccesslists": {"items": [{"networkObjects": [{"name": "mgmt-net"}]}]},
 "/devicesettings/default/sshaccesslists": {"items": [{"networkObjects": [{"name": "mgmt-net"}]}]},
 "/devicesettings/default/snmpservers": {"items": [{"enabled": False, "community": None}]},
 "/policy/accesspolicies": {"items": [{"id": "P1", "name": "NGFW-Access-Policy", "defaultAction": {"action": "DENY", "eventLogAction": "LOG_FLOW_END", "hitCount": {"hitCount": 7}}}]},
 "/policy/accesspolicies/P1/accessrules": {"items": [{"name": "web", "ruleAction": "PERMIT", "eventLogAction": "LOG_FLOW_END"}]},
}
BAD = dict(GOOD)
BAD.update({
 "/devicesettings/default/devicehostnames": {"items": [{"hostname": "firepower"}]},
 "/devicesettings/default/ntp": {"items": [{"enabled": False, "ntpServers": []}]},
 "/devicesettings/default/timezonesettings": {"items": [{"timeZoneObject": None}]},
 "/devicesettings/default/logsettings": {"items": [{"syslogServerLogFilter": {"dataLogging": {"syslogServers": []}}}]},
 "/devicesettings/default/httpaccesslists": {"items": [{"networkObjects": [{"name": "any-ipv4"}, {"name": "any-ipv6"}]}]},
 "/devicesettings/default/sshaccesslists": {"items": [{"networkObjects": [{"name": "any-ipv4"}]}]},
 "/devicesettings/default/snmpservers": {"items": [{"enabled": True, "community": "*********"}]},
 "/policy/accesspolicies": {"items": [{"id": "P1", "defaultAction": {"action": "PERMIT"}}]},
 "/policy/accesspolicies/P1/accessrules": {"items": [{"name": "any", "ruleAction": "PERMIT", "eventLogAction": "LOG_NONE"}]},
})
def fdm(req):
    p = req.url.path.replace("/api/fdm/latest", ""); CALLS.append((req.method, p))
    if p == "/fdm/token":
        b = json.loads(req.content)
        if b["grant_type"] == "password": return httpx.Response(200 if b["password"] == "pw" else 400, json={"access_token": "TOK"})
        STATE["revoked"] += 1; return httpx.Response(200, json={})
    assert req.headers.get("authorization") == "Bearer TOK"
    assert req.method == "GET", "FDM export must be read-only"
    d = BAD if STATE["bad"] else GOOD
    return httpx.Response(200, json=d[p]) if p in d else httpx.Response(404, json={})
T = httpx.MockTransport(fdm)
with ftd.session("192.0.2.84", 443, "ro", "pw", transport=T) as get: txt = ftd.export(get); idn = ftd.identity(get)
assert STATE["revoked"] == 1 and all(m == "GET" for m, p in CALLS if p != "/fdm/token"), CALLS
assert idn == {"hostname": "edge-ftd", "model": "Cisco Firepower Threat Defense for VMware", "serial": "SN1", "version": "FTD 7.4.2-172"}, idn
assert txt.startswith("# MMIT_SOURCE mode=full_api") and "hostname[0].hostname = edge-ftd" in txt and "links" not in txt and "hitCount" not in txt and "version = v1" not in txt
assert "accesspolicy[0].rule[0].ruleAction = PERMIT" in txt and "snmp[0].community = null" in txt, txt
ok("session: token, GETs only, token revoked; export flattened without links/etags; access rules included")
try:
    with ftd.session("192.0.2.84", 443, "ro", "wrong", transport=T) as get: pass
    raise AssertionError("bad password accepted")
except ftd.FdmError as e: assert "FDM login refused" in str(e)
ok("bad password -> clear FdmError")
res = {r.id: r.result for r in evaluate_vendor_config("ftd", txt)}
assert all(v == "MATCH" for v in res.values()) and len(res) == 9, res
ok("hardened FTD: all 9 FTD checks MATCH")
STATE["bad"] = True
with ftd.session("192.0.2.84", 443, "ro", "pw", transport=T) as get: bad = ftd.export(get)
res = {r.id: r.result for r in evaluate_vendor_config("ftd", bad)}
assert all(v in ("MISSING", "MISMATCH") for v in res.values()) and res["FTD-03"] == "MISMATCH" and res["FTD-05"] == "MISMATCH" and res["FTD-07"] == "MISMATCH" and res["FTD-09"] == "MISMATCH", res
ok("default FTD (any access, default hostname, v2c community, permit default, LOG_NONE): every check fails")
unm = {r.id: r.result for r in evaluate_vendor_config("ftd", txt.replace("# MMIT_SOURCE mode=full_api\n", ""))}
assert set(unm.values()) == {"INSUFFICIENT"}, unm
ok("unmarked text (not the MMIT export) -> INSUFFICIENT, never a false MATCH")
assert scanner.device_vendor({"vendor": "Cisco", "model": "FTDv"}) == "ftd" and scanner.device_vendor({"vendor": "Cisco", "model": "Firepower 1120"}) == "ftd"
assert scanner.device_vendor({"vendor": "Cisco", "model": "C8000V"}) == "cisco" and N.guess_vendor({"vendor": "Cisco", "model": "FTDv"}) == "ftd"
ok("vendor detection: FTD/Firepower -> ftd; IOS-XE stays cisco")
STATE["bad"] = False
real = ftd.session
ftd.session = lambda h, p, u, pw, v=False, transport=None: real(h, p, u, pw, v, transport=T)
aid = ex("INSERT INTO assets(name,ip,type,vendor,model) VALUES('ftd1','192.0.2.84','Firewall','Cisco','FTDv')")
t = {"vendor": "ftd", "method": "api", "host": "192.0.2.84", "asset_id": aid, "verify_tls": 0, "port": 443, "cred_id": None}
assert "username + password" in (N.auth_problem(t) or ""), N.auth_problem(t)
agentless.save(aid, "ftd", "api", "192.0.2.84", 443, {"username": "ro", "password": "pw"}, False)
assert N.auth_problem(t) is None
body = N.fetch(t, {"id": aid, "ip": "192.0.2.84"}); assert body.startswith("# MMIT_SOURCE mode=full_api") and N.incomplete("ftd", body) is None
ida = agentless.test("ftd", "api", "192.0.2.84", 443, {"username": "ro", "password": "pw"})
assert ida["serial"] == "SN1" and ida["hostname"] == "edge-ftd", ida
ok("config backup (API, user+password) and Monitoring poll use the FDM session; incomplete() accepts the export")
class J:
    def log(self, m): pass
cfg = scanner.fetch_config(J(), dict(q("SELECT * FROM assets WHERE id=?", (aid,), one=True)), "ftd")
assert cfg and cfg.startswith("# MMIT_SOURCE mode=full_api"); ok("compliance scan uses the Monitoring API credential when there is no backup connection")
print("ALL FTD PASS")

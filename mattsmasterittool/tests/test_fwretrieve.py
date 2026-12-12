"""Firewall config retrieval: payload validation, redaction, PAN/Forti parse, allow-listed read-only API calls via httpx.MockTransport (no network)."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-fwretrieve-"), "itops.db")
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
import json, re, httpx
from app.p4 import fwretrieve as R, fwrules as F
def ok(m): print("PASS", m)
FX = os.path.join(ROOT, "tests", "fixtures", "fwretrieve"); PAN = open(os.path.join(FX, "pan_running.xml")).read(); FGT = open(os.path.join(FX, "forti_full.conf")).read()
# --- validation + parse ---
fmt, body, st, partial = R.validate("paloalto", PAN)
assert fmt == "pan-xml" and st["rules"] == 3 and st["addresses"] == 2 and st["groups"] == 1 and st["nat"] == 1 and not partial, (st, partial); ok("PAN running config (API envelope) -> 3 rules, objects, 1 NAT")
fmt2, body2, st2, p2 = R.validate("fortinet", FGT)
assert fmt2 == "fortigate" and st2["rules"] == 3 and st2["addresses"] >= 2 and st2["nat"] >= 2 and not p2, (st2, p2); ok("FortiGate full config -> 3 policies, addresses, NAT (vip + nat enable)")
assert R.device_info("fortinet", fmt2, body2) == "FGT60F-7.2.5-FW-build1517-230606"; ok("FortiGate model/version from config header")
# Version fallbacks when #config-version= is absent (live SSH often omits it)
_nohdr = "\n".join(body2.splitlines()[1:])
assert R.device_info("fortinet", fmt2, _nohdr)  # hostname+buildno
assert "7.2.5" in R.device_info("fortinet", fmt2, _nohdr, '{"results":{"version":"v7.2.5","serial":"FGTEST","model":"FortiGate-60F"}}')
assert "FortiGate-100F" in R.device_info("fortinet", fmt2, "", "Version: FortiGate-100F v7.2.5,build1517,230606\n")
ok("FortiGate version fallbacks: status JSON + CLI Version line + hostname/buildno")
# VIP / geography / SSL-VPN address resolution
_vip = body2.replace('set dstaddr "web-srv"', 'set dstaddr "vip-web"', 1)
_,_,stv,pv = R.validate("fortinet", _vip); assert not pv and stv["unresolved"] == 0 and "vip-web" in stv.get("fortigate_vips", []), (stv, pv); ok("FortiGate VIP dstaddr resolves (not unresolved)")
_extra = body2 + """
config firewall address
    edit "SSLVPN_TUNNEL_ADDR1"
        set type iprange
        set start-ip 10.212.134.200
        set end-ip 10.212.134.210
    next
    edit "USA"
        set type geography
        set country "US"
    next
end
config vpn ssl settings
end
"""
_extra = _extra.replace('set dstaddr "all"', 'set dstaddr "SSLVPN_TUNNEL_ADDR1" "USA" "vip-web"', 1)
_,_,stx,px = R.validate("fortinet", _extra); assert not px and stx["unresolved"] == 0, (stx, px); ok("FortiGate SSL-VPN tunnel + geography + VIP refs resolve")
# Nested config under firewall vip (FortiOS 7.4+ emits config quic in show full-configuration).
# A flat section flag was cleared on the inner end, so later VIP names were dropped.
_nested = """
config firewall vip
    edit "vip-web"
        set extip 203.0.113.10
        set mappedip "10.20.1.10"
        config quic
            set max-idle-timeout 300
        end
    next
    edit "vip-api"
        set extip 203.0.113.11
        set mappedip "10.20.1.11"
        config realservers
            edit 1
                set ip 10.20.1.11
            next
        end
    next
end
config firewall policy
    edit 1
        set srcintf "any"
        set dstintf "any"
        set srcaddr "all"
        set dstaddr "vip-web" "vip-api"
        set service "ALL"
        set action accept
    next
end
"""
_,_,stn,pn = R.validate("fortinet", _nested)
assert not pn and stn["unresolved"] == 0 and set(stn.get("fortigate_vips") or []) >= {"vip-web", "vip-api"}, (stn, pn)
ok("FortiGate VIPs after nested config quic/realservers still resolve")

assert R.device_info("paloalto", "pan-xml", "", "<response><result><system><sw-version>10.2.4</sw-version><model>PA-440</model></system></result></response>") == "PAN-OS 10.2.4 PA-440"; ok("PAN version from show system info")
def bad(v, t, frag):
    try: R.validate(v, t)
    except ValueError as e: assert frag in str(e), (frag, str(e)); return
    raise AssertionError(f"accepted bad payload: {frag}")
bad("paloalto", "", "empty or truncated"); bad("paloalto", "<html><head><title>PAN-OS</title></head><body>Login to continue to the management UI</body></html>", "HTML page")
bad("fortinet", '{"http_method":"GET","status":"error","http_status":403,"error":-37}', "JSON API response")
bad("paloalto", '<response status="error" code="403"><result><msg>Invalid credentials.</msg></result></response>', "PAN-OS API refused")
bad("paloalto", PAN[:len(PAN) // 2], "malformed or truncated"); bad("fortinet", "config system global\n set hostname x\nend\n" + "#" * 40, "no 'config firewall policy'")
bad("fortinet", "Command fail. Return code -61\n" + "x" * 40, "contains no configuration")
bad("paloalto", PAN.replace("<entry name=\"allow-web\"", "<x name=\"a\"").split("<rulebase>")[0] + "<rulebase><security><rules></rules></security></rulebase></entry></vsys></entry></devices></config></result></response>", "no security policy rules")
bad("juniper", "x" * 50, "not supported"); ok("refused: empty, HTML, JSON error, PAN error XML, truncated XML, Forti w/o policy, CLI error, zero rules, unsupported vendor")
_, _, stp, pp = R.validate("fortinet", FGT.replace('    edit "web-srv"\n        set subnet 10.20.1.10 255.255.255.255\n    next\n', ""))
assert pp and "unresolved" in pp[0] and stp["unresolved"] == 1; ok("missing referenced object -> PARTIAL with reason")
# --- PAN-OS predefined regions vs genuine missing objects ---
def pan_dst(*members, extra_obj=""):
    x = PAN.replace("<destination><member>web-srv</member></destination>", "<destination>" + "".join(f"<member>{m}</member>" for m in members) + "</destination>", 1)
    return x.replace("<address>", "<address>" + extra_obj, 1) if extra_obj else x
_, _, st, pp = R.validate("paloalto", pan_dst("US")); assert not pp and st["unresolved"] == 0 and st["predefined_regions"] == ["US"]; ok("PAN predefined region 'US' (ISO 3166 code) is not an unresolved reference")
_, _, st, pp = R.validate("paloalto", pan_dst("US", "USA")); assert pp and st["unresolved"] == 1 and "USA" in pp[0] and st["predefined_regions"] == ["US"]; ok("genuinely missing 'USA' object still Partial alongside region 'US'")
_, _, st, pp = R.validate("paloalto", pan_dst("XX")); assert pp and "XX" in pp[0] and st["predefined_regions"] == []; ok("non-region two-letter name 'XX' stays unresolved (no blanket 2-letter suppression)")
_, _, st, pp = R.validate("paloalto", pan_dst("A1", "EU")); assert not pp and st["predefined_regions"] == ["A1", "EU"]; ok("PAN extra region codes A1/EU recognised")
_, _, st, pp = R.validate("paloalto", pan_dst("US", extra_obj='<entry name="US"><ip-netmask>203.0.113.0/24</ip-netmask></entry>')); assert not pp and st["predefined_regions"] == [] and st["addresses"] >= 1; ok("custom address object named 'US' resolves as the object, not a region")
_, _, st, pp = R.validate("paloalto", pan_dst("Branch-East").replace("<rulebase>", '<region><entry name="Branch-East"><address><member>10.9.0.0/16</member></address></entry></region><rulebase>', 1)); assert not pp and st["predefined_regions"] == []; ok("custom region object resolves")
_, _, st, pp = R.validate("fortinet", FGT.replace('set dstaddr "web-srv"', 'set dstaddr "US"', 1)); assert "US" not in str(st.get("predefined_regions")) and (pp and "US" in pp[0]); ok("FortiGate: 'US' not treated as a PAN region")
# --- PAN device info: tag order / error envelope ---
assert R.device_info("paloalto", "pan-xml", "", "<response status='success'><result><system><hostname>h</hostname><model>PA-440</model><serial>x</serial><sw-version>11.1.6-h40</sw-version></system></result></response>") == "PAN-OS 11.1.6-h40 PA-440"
assert R.device_info("paloalto", "pan-xml", "", "<response><result><system><sw-version>10.2.4</sw-version><model>PA-220</model></system></result></response>") == "PAN-OS 10.2.4 PA-220"
assert "unavailable" in R.device_info("paloalto", "pan-xml", "", '<response status="error" code="403"><msg>denied</msg></response>') and R.device_info("paloalto", "pan-xml", "", "") == ""
ok("PAN device info parsed regardless of tag order (11.x model-before-version); refused info reported, config unaffected")
# --- redaction ---
for raw, sec in ((body, ("SECRETHASHVALUE", "SUPERSECRETPSK")), (body2, ("SH2SECRETADMINHASH", "SUPERSECRETFORTIPSK"))):
    red = R.redact(raw); assert not any(s in red for s in sec) and "**REDACTED**" in red, red[:300]
red = R.redact(body); assert F.parse_pan_xml(red)[0] == F.parse_pan_xml(body)[0]; ok("secrets redacted (phash, PSK, admin hash) and PAN rule semantics unchanged after redaction")
assert F.parse_fortigate(R.redact(body2))[0] == F.parse_fortigate(body2)[0]; ok("FortiGate rule semantics unchanged after redaction")
# --- transport: only allow-listed read-only calls ---
CALLS = []
def handler(req):
    CALLS.append((req.method, str(req.url)))
    if "fail403" in str(req.url.host): return httpx.Response(403, text="forbidden")
    if req.url.path == "/api/":
        cmd = req.url.params.get("cmd", "")
        return httpx.Response(200, text=PAN if "<config>" in cmd else "<response status='success'><result><system><sw-version>10.2.4</sw-version><model>PA-440</model></system></result></response>")
    if req.url.path == "/api/v2/monitor/system/config/backup": return httpx.Response(200, text=FGT)
    return httpx.Response(404)
R._transport = httpx.MockTransport(handler)
cid = ex("INSERT INTO vault_creds(name,kind,username,secret_enc) VALUES('k','api','u',?)", (__import__("app.scanner", fromlist=["x"])._enc({"secret": "APIKEY"}),))
t, info = R.fetch({"id": 1, "ip": "192.0.2.10"}, {"vendor": "paloalto", "method": "api", "cred_id": cid, "asset_id": 1, "port": None, "verify_tls": 0})
assert "<config" in t and "PA-440" in info and all(m == "GET" for m, _ in CALLS) and all("show" in u_ for _, u_ in CALLS) and all("192.0.2.10" in u_ for _, u_ in CALLS); ok("PAN API: only GET type=op <show> calls to the asset IP")
CALLS.clear(); t, _ = R.fetch({"id": 1, "ip": "192.0.2.11"}, {"vendor": "fortinet", "method": "api", "cred_id": cid, "asset_id": 1, "port": 8443, "verify_tls": 0})
assert "config firewall policy" in t and CALLS == [("GET", "https://192.0.2.11:8443/api/v2/monitor/system/config/backup?scope=global"), ("GET", "https://192.0.2.11:8443/api/v2/monitor/system/status")]; ok("FortiGate API: GET config backup + GET status only")
try: R.fetch({"id": 1, "ip": "fail403.example"}, {"vendor": "paloalto", "method": "api", "cred_id": cid, "asset_id": 1, "port": None, "verify_tls": 0}); raise AssertionError("403 accepted")
except R.Attempt as e: assert e.outcome == "denied" and "denied by device (HTTP 403)" in str(e); ok("HTTP 403 reported as denied")
try: R.fetch({"id": 1, "ip": "fail403.example"}, {"vendor": "fortinet", "method": "api", "cred_id": cid, "asset_id": 1, "port": 443, "verify_tls": 0}); raise AssertionError("403 accepted")
except R.Attempt as e:
    assert e.outcome == "denied" and "HTTP 403" in str(e) and "Trusted Hosts" in str(e) and "access profile" in str(e).lower()
    ok("FortiGate HTTP 403 includes access-profile / trusted-hosts guidance (no device changes)")
srcs = open(os.path.join(ROOT, "app", "p4", "fwretrieve.py")).read()
assert not re.search(r"\bcl?\.(post|put|patch|delete)\(|httpx\.(post|put|patch|delete)\(|\"type\": \"(commit|config)\"|action=(set|edit|delete)", srcs); ok("module has no write/commit/POST/PUT/DELETE device calls")
# --- multi-method fallback (one attempt per saved connection; no network) ---
from app import scanner as S
ex("INSERT INTO orgs(name) VALUES('FA')"); ex("INSERT INTO orgs(name) VALUES('FB')")
OA = q("SELECT id FROM orgs WHERE name='FA'", one=True)["id"]; OB = q("SELECT id FROM orgs WHERE name='FB'", one=True)["id"]
def dev(name, ip, org, vendor="Palo Alto"):
    return ex("INSERT INTO assets(name,type,ip,vendor,org_id) VALUES(?,?,?,?,?)", (name, "Firewall", ip, vendor, org))
def dc(aid, method, vendor, cr, host=None):
    return ex("INSERT INTO device_creds(asset_id,method,vendor,host,creds_enc,enabled) VALUES(?,?,?,?,?,1)", (aid, method, vendor, host, S._enc(cr)))
SSH = []
def ssh_ok(body):
    def f(host, port, user, pw, cmds): SSH.append((host, port, user, cmds)); return body
    return f
def run(aid):
    rid = ex("INSERT INTO fw_retrievals(asset_id,ts,who,vendor,method,status) VALUES(?,?,?,?,?,'Queued')", (aid, now(), "t", "x", "x"))
    R._job(rid, aid, "t"); r = q("SELECT * FROM fw_retrievals WHERE id=?", (rid,), one=True); r["att"] = json.loads(r["attempts"] or "[]"); return r
PANSET = "set rulebase security rules allow-web from trust\nset rulebase security rules allow-web to untrust\nset rulebase security rules allow-web source any\nset rulebase security rules allow-web destination any\nset rulebase security rules allow-web service service-https\nset rulebase security rules allow-web application any\nset rulebase security rules allow-web action allow\n"
# 1) API 403 -> SSH success (FortiGate)
a1 = dev("fb-fgt", "192.0.2.21", OA, "Fortinet"); dc(a1, "api", "Fortinet", {"api_key": "K1"}); dc(a1, "ssh", "Fortinet", {"username": "ro", "password": "P1"})
def h403(req): CALLS.append((req.method, str(req.url))); return httpx.Response(403, text="forbidden")
R._transport = httpx.MockTransport(h403); R._ssh = ssh_ok(FGT); SSH.clear(); CALLS.clear()
r = run(a1); assert r["status"] == "Success" and r["method"] == "ssh" and [x["outcome"] for x in r["att"]] == ["denied", "success"], r["att"]
assert SSH == [("192.0.2.21", 22, "ro", R.READ_OPS[("fortinet", "ssh", "config")])] and all(m == "GET" for m, _ in CALLS); ok("API 403 -> independently saved read-only SSH succeeds (one attempt each, allow-listed commands, asset IP)")
# 2) SSH-configured backup target fails -> API succeeds (backup target preferred first)
a2 = dev("fb-pan", "192.0.2.22", OA); dc(a2, "api", "Palo Alto", {"api_key": "K2"}); d2 = dc(a2, "ssh", "Palo Alto", {"username": "ro", "password": "P2"})
ex("INSERT INTO cfg_targets(asset_id,vendor,method,cred_id,host,enabled,interval_hours) VALUES(?,?,?,?,?,1,24)", (a2, "paloalto", "ssh", None, None))
def sshfail(*a): raise TimeoutError("timed out")
R._transport = httpx.MockTransport(handler); R._ssh = sshfail; CALLS.clear()
r = run(a2); assert r["status"] == "Success" and r["method"] == "api" and [(x["source"], x["outcome"]) for x in r["att"]] == [("Config-backup connection", "timeout"), ("device credential (API)", "success")], r["att"]
ok("configured SSH backup connection timed out -> API fallback succeeded; SSH device cred not tried twice")
# 3) partial is not full success: API partial -> SSH full wins
a3 = dev("fb-fgt3", "192.0.2.23", OA, "Fortinet"); dc(a3, "api", "Fortinet", {"api_key": "K3"}); dc(a3, "ssh", "Fortinet", {"username": "ro", "password": "P3"})
PARTIAL = FGT.replace('    edit "web-srv"\n        set subnet 10.20.1.10 255.255.255.255\n    next\n', "")
def hpart(req): return httpx.Response(200, text=PARTIAL)
R._transport = httpx.MockTransport(hpart); R._ssh = ssh_ok(FGT)
r = run(a3); assert r["status"] == "Success" and r["method"] == "ssh" and [x["outcome"] for x in r["att"]] == ["partial", "success"]; ok("partial API config not accepted as full success; SSH full config used")
# 4) paged / truncated SSH output refused
R._transport = httpx.MockTransport(h403); R._ssh = ssh_ok(FGT[: len(FGT) // 2] + "\n--More-- ")
r = run(a1); assert r["status"] == "Failed" and r["att"][1]["outcome"] == "invalid" and "paged" in r["att"][1]["detail"]; ok("paged (--More--) SSH output refused as incomplete")
R._ssh = ssh_ok(FGT.rstrip().rsplit("\nend", 1)[0] + "\n    next\n")
r = run(a1); assert r["status"] == "Failed" and "truncated" in r["att"][1]["detail"], r["att"]; ok("SSH output ending mid-config refused (truncated)")
# 5) all failed -> prior analysis preserved
R._ssh = ssh_ok(FGT); r0 = run(a1); prev = q("SELECT COUNT(*) n FROM fw_analyses WHERE asset_id=?", (a1,), one=True)["n"]
class AuthErr(Exception): pass
AuthErr.__name__ = "AuthenticationException"
def sshdeny(*a): raise AuthErr("Authentication failed.")
R._ssh = sshdeny; r = run(a1)
assert r["status"] == "Failed" and [x["outcome"] for x in r["att"]] == ["denied", "denied"] and "all saved connections failed" in r["error"]
assert q("SELECT COUNT(*) n FROM fw_analyses WHERE asset_id=?", (a1,), one=True)["n"] == prev and "P1" not in r["error"] and "K1" not in r["error"]; ok("all methods denied -> Failed, prior analysis kept, no secrets in error")
# 6) no credentials
a6 = dev("fb-none", "192.0.2.26", OA)
try: R._authorize({"is_platform_admin": 1, "username": "admin"}, a6); raise AssertionError
except R.HTTPException as e: assert e.status_code == 400 and "No saved read-only connection" in e.detail; ok("no saved connections -> refused before any job")
# 7) unauthorized candidates never tried: host override + cross-tenant vault credential + other device's cred
a7 = dev("fb-x", "192.0.2.27", OA); dc(a7, "api", "Palo Alto", {"api_key": "K7"}, host="10.66.66.66")
vb = ex("INSERT INTO vault_creds(name,kind,username,secret_enc,org_id) VALUES('b-ssh','ssh_password','u',?,?)", (S._enc({"secret": "BSECRET"}), OB))
ex("INSERT INTO cfg_targets(asset_id,vendor,method,cred_id,host,enabled,interval_hours) VALUES(?,?,?,?,?,1,24)", (a7, "paloalto", "ssh", vb, None))
SSH.clear(); CALLS.clear(); R._ssh = ssh_ok(PANSET); R._transport = httpx.MockTransport(handler)
st = {x["source"]: x["state"] for x in R.availability(q("SELECT * FROM assets WHERE id=?", (a7,), one=True))}
assert st == {"Config-backup connection": "unauthorized", "device credential (API)": "unauthorized"}, st
try: R._authorize({"is_platform_admin": 1, "username": "admin"}, a7); raise AssertionError
except R.HTTPException as e: assert e.status_code == 400 and "another organization" in e.detail and "differs" in e.detail
r = run(a7); assert r["status"] == "Failed" and {x["outcome"] for x in r["att"]} == {"unauthorized"} and not SSH and not CALLS; ok("cross-tenant credential and host override (SSRF) refused and never contacted")
# 8) ownership change between request and background attempt -> aborted, nothing contacted
oc = R.candidates
def flip(a):
    cs = oc(a); ex("UPDATE assets SET org_id=? WHERE id=?", (OB, a["id"])); return cs
R.candidates = flip; SSH.clear(); CALLS.clear(); R._ssh = ssh_ok(PANSET)
r = run(a2); R.candidates = oc; ex("UPDATE assets SET org_id=? WHERE id=?", (OA, a2))
assert r["status"] == "Failed" and all(x["outcome"] == "unauthorized" and "ownership changed" in x["detail"] for x in r["att"]) and not SSH and not CALLS, r["att"]
ok("device moved to another tenant mid-job -> every candidate re-authorized and refused, nothing contacted")
# 9) timeout classified; budget skip
R._transport = httpx.MockTransport(lambda req: (_ for _ in ()).throw(httpx.ReadTimeout("t"))); R._ssh = sshfail
r = run(a1); assert [x["outcome"] for x in r["att"]] == ["timeout", "timeout"] and r["status"] == "Failed"; ok("API and SSH timeouts classified, bounded, Failed")
a10 = dev("fb-apionly", "192.0.2.30", OA, "Fortinet"); dc(a10, "api", "Fortinet", {"api_key": "K10"}); R._transport = httpx.MockTransport(h403); SSH.clear(); R._ssh = ssh_ok(FGT)
r = run(a10); assert r["status"] == "Failed" and [(x["method"], x["outcome"]) for x in r["att"]] == [("api", "denied"), ("ssh", "not_configured")] and not SSH, r["att"]
st = {x["method"]: x["state"] for x in R.availability(q("SELECT * FROM assets WHERE id=?", (a10,), one=True))}; assert st == {"api": "ready", "ssh": "not_configured"}
ok("API 403 with no saved SSH credential -> SSH reported 'not configured', never attempted (no other credentials guessed)")
# explicit method choice limits attempts
R._transport = httpx.MockTransport(handler); CALLS.clear(); SSH.clear(); R._ssh = ssh_ok(FGT)
rid = ex("INSERT INTO fw_retrievals(asset_id,ts,who,vendor,method,status) VALUES(?,?,?,?,?,'Queued')", (a1, now(), "t", "x", "x")); R._job(rid, a1, "t", "ssh")
r = q("SELECT * FROM fw_retrievals WHERE id=?", (rid,), one=True); assert r["status"] == "Success" and [x["method"] for x in json.loads(r["attempts"])] == ["ssh"] and not CALLS; ok("explicit 'SSH only' choice: API not attempted")
# netcfg backup collector: SSH connection never uses an API token (root cause of 'No authentication methods available')
from app.p4 import netcfg as N
t = {"asset_id": a10, "method": "ssh", "cred_id": None}
assert N._creds(t) == {} and "no SSH login" in N.auth_problem(t); assert N.auth_problem(dict(t, method="api")) is None
ex("INSERT INTO cfg_targets(asset_id,vendor,method,cred_id,interval_hours,enabled) VALUES(?,?,?,?,24,1)", (a10, "fortinet", "ssh", None)); calls = []
S._ssh_shell, orig_ssh = (lambda *a: calls.append(a) or ""), S._ssh_shell
assert N.pull(a10) is None and not calls; st = q("SELECT last_status FROM cfg_targets WHERE asset_id=?", (a10,), one=True)["last_status"]
assert st.startswith("NOT CONFIGURED: no SSH login"); S._ssh_shell = orig_ssh
ok("backup pull with SSH method + only an API device credential: refused before connecting with actionable NOT CONFIGURED status (no API token sent as SSH)")
# FortiGate interactive session with login-banner opt-in, through the analyzer fallback
from app.p4 import fwssh as W
N.migrate(); N.migrate()
sys.path.insert(0, os.path.dirname(__file__)); import test_fwssh as TW
a11 = dev("fb-banner", "192.0.2.31", OA, "Fortinet"); dc(a11, "ssh", "Fortinet", {"username": "ro", "password": "P11"})
ex("INSERT INTO cfg_targets(asset_id,vendor,method,cred_id,interval_hours,enabled,accept_banner) VALUES(?,?,?,?,24,1,0)", (a11, "fortinet", "ssh", None))
def forti(host, port, user, pw, cmd, accept):
    ch = TW.Chan(list(TW.BANNER), {"a": [["\r\nFGT # "]], cmd: [[cmd, FGT, "FGT # "]]}); c = TW.Clock(); return W.run(ch, cmd, accept, clock=c, sleep=c.sleep)
R._ssh = None; R._forti = forti; R._transport = None
r = run(a11); assert r["status"] == "Failed" and r["att"][0]["outcome"] == "not_configured" and "Accept FortiGate login banner" in r["att"][0]["detail"], r["att"]; ok("banner opt-in off -> attempt 'not configured' with fix, prior analyses untouched")
ex("UPDATE cfg_targets SET accept_banner=1 WHERE asset_id=?", (a11,))
r = run(a11); assert r["status"] == "Success" and r["att"][0]["outcome"] == "success", r["att"]; ok("banner opt-in on -> recognised banner accepted, full config analysed")
N_fetch_calls = []
import app.p4.fwssh as W2; orig_oar = W2.open_and_run
W2.open_and_run = lambda h, p, u_, pw, cmd, acc: (N_fetch_calls.append(acc), forti(h, p, u_, pw, cmd, acc))[1]
os.environ.pop("ITOPS_CFG_FIXTURE_DIR", None); res = N.pull(a11); W2.open_and_run = orig_oar
assert res and N_fetch_calls == [True] and q("SELECT COUNT(*) n FROM cfg_versions WHERE asset_id=?", (a11,), one=True)["n"] == 1; ok("backup collector uses the same session with the connection's banner opt-in")
R._forti = None
# banner-only output must never become a config version (root cause of the 733-byte FortiGate "version #1")
BANNER_ONLY = "POST WARNING:\nThis is a private computer system.\n\n(Press 'a' to accept):"
assert N.incomplete("fortinet", BANNER_ONLY) and N.incomplete("fortinet", FGT) is None and N.incomplete("paloalto", PAN) is None
n0 = q("SELECT COUNT(*) n FROM cfg_versions WHERE asset_id=?", (a11,), one=True)["n"]
W2.open_and_run = lambda *a: BANNER_ONLY; res = N.pull(a11); W2.open_and_run = orig_oar
st = q("SELECT last_status FROM cfg_targets WHERE asset_id=?", (a11,), one=True)["last_status"]
assert res is None and "login banner prompt only" in st and q("SELECT COUNT(*) n FROM cfg_versions WHERE asset_id=?", (a11,), one=True)["n"] == n0; ok("banner/prompt-only output refused by backup collector, nothing saved")
R._transport = None; R._ssh = None
print("ALL FWRETRIEVE UNIT PASS")

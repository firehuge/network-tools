"""Lab vendor pass: PAN-OS management mode (Panorama / managed / standalone), F5 + Cisco compliance provenance, F5 API auth, SSH identity parsing. No network."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-labvendor-"), "itops.db")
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
import httpx
from app.p4 import panos, netcfg as N, fwretrieve as R
from app import scanner, agentless
from app.compliance.evaluate import evaluate_vendor_config
def ok(m): print("PASS", m)
S = lambda body: f"<response status='success'><result>{body}</result></response>"
INFO_FW = S("<system><hostname>fw1</hostname><model>PA-VM</model><sw-version>11.1.13</sw-version></system>")
INFO_PANO = S("<system><hostname>pano1</hostname><model>Panorama</model><sw-version>11.1.13</sw-version></system>")
PS_MANAGED = S("<![CDATA[Panorama Server 1 : 192.0.2.80\n    Connected     : yes\n    HA state      : Unknown\n]]>")
PS_NONE = S("")
# --- mode detection ---
assert panos.mode_from(INFO_PANO, PS_NONE) == "panorama"
assert panos.mode_from(INFO_FW, PS_MANAGED) == "managed"
assert panos.mode_from(INFO_FW, PS_NONE) == "standalone"
assert panos.mode_from("", "") == "standalone"
ok("PAN-OS mode: Panorama / Panorama-managed / standalone (unreadable -> standalone)")
LOCAL = S("<config><devices><entry name='localhost.localdomain'><deviceconfig><system><hostname>fw1</hostname></system></deviceconfig></entry></devices></config>")
EFF = S("<config><devices><entry name='localhost.localdomain'><deviceconfig><system><login-banner>Authorized use only</login-banner></system></deviceconfig><vsys><entry name='vsys1'><rulebase><security><rules><entry name='pushed'><action>allow</action></entry></rules></security></rulebase></entry></vsys></entry></devices></config>")
def getter(ps, eff_ok=True):
    calls = []
    def get(cmd):
        calls.append(cmd)
        if "system><info" in cmd: return INFO_FW
        if "panorama-status" in cmd: return ps
        if "effective-running" in cmd: return EFF if eff_ok else S("").replace("success", "error")
        return LOCAL
    return get, calls
g, calls = getter(PS_MANAGED); body, mode, src = panos.running_config(g)
assert mode == "managed" and "pushed" in body and src.startswith("effective-running") and all("<show>" in c for c in calls)
g, calls = getter(PS_NONE); body, mode, src = panos.running_config(g)
assert mode == "standalone" and "pushed" not in body and not any("effective" in c for c in calls)
g, calls = getter(PS_MANAGED, eff_ok=False); body, mode, src = panos.running_config(g)
assert mode == "managed" and src.startswith("local running only") and "<hostname>fw1" in body
ok("managed firewall -> effective-running (pushed rules/settings); standalone -> running; refusal labelled local-only; show commands only")
PANO_CFG = "# MMIT_SOURCE mode=full_xml\n" + S("<config><devices><entry name='localhost.localdomain'><deviceconfig><system><hostname>pano1</hostname></system></deviceconfig><template><entry name='T1'><config><devices><entry><deviceconfig><system><login-banner>tmpl banner</login-banner><idle-timeout>5</idle-timeout></system></deviceconfig></entry></devices></config></entry></template><device-group><entry name='DG1'/></device-group></entry></devices></config>")
own = panos.panorama_own(PANO_CFG)
assert own.startswith("# MMIT_SOURCE mode=full_xml\n") and "tmpl banner" not in own and "DG1" not in own and "pano1" in own
res = {r.id: r.result for r in evaluate_vendor_config("paloalto", own)}
assert res["PAN-03"] != "MATCH" and res["PAN-04"] != "MATCH", res
ok("Panorama: template / device-group values do not satisfy Panorama's own checks")
# --- managed retrieval via fwretrieve ---
CALLS = []
PAN_EFF = open(os.path.join(ROOT, "tests", "fixtures", "fwretrieve", "pan_running.xml")).read()
def h(req):
    cmd = req.url.params.get("cmd", ""); CALLS.append(cmd)
    if "panorama-status" in cmd: return httpx.Response(200, text=PS_MANAGED)
    if "system><info" in cmd: return httpx.Response(200, text=INFO_FW)
    if "effective-running" in cmd: return httpx.Response(200, text=PAN_EFF)
    return httpx.Response(200, text=LOCAL)
R._transport = httpx.MockTransport(h)
cid = ex("INSERT INTO vault_creds(name,kind,username,secret_enc) VALUES('k','api','u',?)", (scanner._enc({"secret": "APIKEY"}),))
t, info = R.fetch({"id": 1, "ip": "192.0.2.10"}, {"vendor": "paloalto", "method": "api", "cred_id": cid, "asset_id": 1, "port": None, "verify_tls": 0})
assert t == PAN_EFF and any("effective-running" in c for c in CALLS) and all(c.startswith("<show>") for c in CALLS)
assert R.validate("paloalto", t)[2]["rules"] > 0
ok("rule retrieval on a Panorama-managed firewall reads effective-running (pushed rules included), show-only")
# --- F5 API auth (Basic, not a key) ---
aid = ex("INSERT INTO assets(name,ip,type,vendor) VALUES('f5a','192.0.2.40','Load Balancer','F5')")
agentless.save(aid, "f5", "api", "192.0.2.40", 443, {"username": "ro", "password": "pw"}, False)
assert N.auth_problem({"asset_id": aid, "vendor": "f5", "method": "api"}) is None
aid2 = ex("INSERT INTO assets(name,ip,type,vendor) VALUES('f5b','192.0.2.41','Load Balancer','F5')")
agentless.save(aid2, "f5", "api", "192.0.2.41", 443, {"username": "ro"}, False)
assert "username + password" in N.auth_problem({"asset_id": aid2, "vendor": "f5", "method": "api"})
assert "API key" in N.auth_problem({"asset_id": aid2, "vendor": "paloalto", "method": "api"})
ok("F5 API backup connection authenticates with username + password (no false 'no API key')")
assert scanner.device_vendor({"vendor": "F5", "model": "BIG-IP"}) == "f5" and scanner.device_vendor({"vendor": "Cisco"}) == "cisco" and scanner.device_vendor({"vendor": "Dell"}) is None
ok("compliance vendor detection includes F5 BIG-IP")
# --- F5 compliance ---
F5_BAD = """sys global-settings {
    hostname bigip1.lab
}
sys httpd { }
sys sshd { }
auth password-policy { }
# MMIT_F5_LIST sys global-settings
sys global-settings {
    gui-security-banner enabled
    gui-security-banner-text "Welcome"
    hostname bigip1.lab
}
# MMIT_F5_LIST sys httpd
sys httpd {
    allow { All }
    auth-pam-idle-timeout 1200
    ssl-protocol "all -SSLv2 -SSLv3"
}
# MMIT_F5_LIST sys sshd
sys sshd {
    allow { All }
    banner disabled
    inactivity-timeout 0
}
# MMIT_F5_LIST auth password-policy
auth password-policy {
    max-login-failures 0
    minimum-length 6
    policy-enforcement disabled
}
# MMIT_F5_LIST sys ntp
sys ntp {
    servers none
}
# MMIT_F5_LIST sys snmp
sys snmp {
    communities {
        /Common/comm-public {
            community-name public
            source default
        }
    }
}
"""
F5_GOOD = """# MMIT_F5_LIST sys global-settings
sys global-settings {
    gui-security-banner enabled
    gui-security-banner-text "You are accessing an authorized system"
}
sys httpd {
    allow { 192.0.2.0/24 }
    auth-pam-idle-timeout 600
    ssl-protocol "all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1"
}
sys sshd {
    allow { 192.0.2.0/24 }
    banner enabled
    banner-text "authorized use only"
    inactivity-timeout 600
}
auth password-policy {
    max-login-failures 3
    minimum-length 15
    policy-enforcement enabled
}
sys ntp {
    servers { 192.0.2.123 }
}
sys snmp {
    communities none
}
sys syslog {
    remote-servers {
        r1 {
            host 192.0.2.50
        }
    }
}
"""
bad = {r.id: r.result for r in evaluate_vendor_config("f5", "# MMIT_SOURCE mode=full_cli\n" + F5_BAD)}
good = {r.id: r.result for r in evaluate_vendor_config("f5", "# MMIT_SOURCE mode=full_cli\n" + F5_GOOD)}
assert all(v == "MATCH" for v in good.values()) and len(good) == 13, good
assert bad["F5-01"] == "MATCH" and all(bad[k] != "MATCH" for k in bad if k != "F5-01"), bad
unm = {r.id: r.result for r in evaluate_vendor_config("f5", F5_GOOD)}
assert set(unm.values()) == {"INSUFFICIENT"}, unm
ok("F5 BIG-IP: 13 hardening checks score from full config (defaults via all-properties); unmarked text -> INSUFFICIENT")
# --- Cisco provenance ---
IOS = "Building configuration...\n!\nversion 17.18\nhostname r1\n!\nno aaa new-model\nip http server\nline vty 0 4\n transport input ssh\n!\nend\n"
r = {x.id: x.result for x in evaluate_vendor_config("cisco", IOS)}
assert "INSUFFICIENT" not in r.values() and r["IOS-07"] == "MISMATCH" and r["IOS-01"] == "MATCH" and r["IOS-10"] == "MISSING", r
r2 = {x.id: x.result for x in evaluate_vendor_config("cisco", "hostname r1\ninterface Gi1\n")}
assert set(r2.values()) == {"INSUFFICIENT"}, r2
ok("Cisco IOS: whole show running-config scores (was INSUFFICIENT for every rule); fragments stay INSUFFICIENT")
# --- SSH identity parsing ---
IOSV = "Cisco IOS XE Software, Version 17.18.05\nc8kv-lab uptime is 2 days\ncisco C8000V (VXE) processor (revision VXE) with 1M bytes\nProcessor board ID 9ABCDEF1234\n"
d = agentless.parse_ssh_identity("cisco", IOSV)
assert d == {"version": "17.18.05", "serial": "9ABCDEF1234", "model": "C8000V", "hostname": "c8kv-lab"}, d
F5V = "Sys::Version\nMain Package\n  Product     BIG-IP\n  Version     17.1.2.2\n  Build       0.0.10\nsys global-settings {\n    hostname bigip1.lab\n}\n"
d = agentless.parse_ssh_identity("f5", F5V)
assert d["version"] == "BIG-IP 17.1.2.2" and d["hostname"] == "bigip1.lab", d
ok("SSH identity: IOS-XE hostname/model/serial/version and tmsh version/hostname parsed")
PUSHED = "# MMIT_SOURCE mode=full_xml\n" + S("<config><devices><entry name='localhost.localdomain'><deviceconfig ptpl='T'><system ptpl='T'><login-banner ptpl=\"TPL-DEV\">Authorized</login-banner></system><setting><management><idle-timeout ptpl=\"TPL-DEV\">10</idle-timeout></management></setting></deviceconfig></entry></devices></config>")
r = {x.id: x.result for x in evaluate_vendor_config("paloalto", PUSHED.replace("'", '"'))}
assert r["PAN-03"] == "MATCH" and r["PAN-04"] == "MATCH", r
ok("Panorama-pushed values (ptpl attributes in effective-running) satisfy the rules")

# FortiOS 7.4: FIPS-CC on but `config system fips-cc` empty in show full-configuration -> CMDB supplement scores FGT-07
fa = ex("INSERT INTO assets(name,ip,type,vendor,model) VALUES('fgt-fips','192.0.2.22','Firewall','Fortinet','FortiGate')")
agentless.save(fa, "fortinet", "api", "192.0.2.22", 443, {"api_key": "K"}, False)
_real_get = scanner.httpx.get
def _fg(url, **kw):
    if url.endswith("/system/fips-cc"): return httpx.Response(200, json={"results": {"status": "enable"}}, request=httpx.Request("GET", url))
    return httpx.Response(200, json={"results": {"strong-crypto": "enable"}}, request=httpx.Request("GET", url))
scanner.httpx.get = _fg
sup = scanner._forti_hidden_globals(dict(q("SELECT * FROM assets WHERE id=?", (fa,), one=True)))
scanner.httpx.get = _real_get
assert "config system fips-cc\n    set status enable" in sup and "set strong-crypto enable" in sup, sup
cfg = "# MMIT_SOURCE mode=full_cli\nconfig system global\n    set hostname x\nend\nconfig system fips-cc\nend\n" + sup
r = {x.id: x.result for x in evaluate_vendor_config("fortinet", cfg)}
assert r["FGT-07"] == "MATCH" and r["FGT-06"] == "MATCH", r
assert {x.id: x.result for x in evaluate_vendor_config("fortinet", "# MMIT_SOURCE mode=full_cli\nconfig system global\n    set hostname x\nend\nconfig system fips-cc\nend\n")}["FGT-07"] != "MATCH"
ok("FortiGate FIPS-CC: empty CLI block + CMDB status enable -> FGT-07 MATCH (without the supplement it is not)")
print("ALL LAB VENDOR PASS")

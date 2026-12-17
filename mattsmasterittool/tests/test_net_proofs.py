"""B-10 network proofs: evaluators on synthetic configs (pass / fail / review / n-a), bucket coverage, evidence artifacts with hashes, sign-off and carry-forward,
checklist fill, findings, tenancy and role gates, CSRF on the mutations, optional AI off by default. Script style (own temp DB)."""
import os, sys, tempfile, re, json, hashlib
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.db import ex, hashpw, q, now
from app.compliance import net_proofs as npf, linux_evidence as le
def ok(m): print("PASS", m)
P = {k: v[0] for k, v in npf.PARAMS.items()}
def ev(plat, rid, cfg, **kw):
    return npf.EVAL[plat][rid](cfg, {**P, **kw})[0]

ASA = """ASA Version 9.16(2)
hostname fw1
logging enable
logging buffered informational
logging buffer-size 32768
logging trap notifications
logging host inside 10.0.0.1 6/1514
logging host inside 10.0.0.2 6/1514
logging permit-hostdown
logging mail errors
logging from-address a@x.invalid
logging recipient-address b@x.invalid level errors
smtp-server 10.0.0.9
threat-detection basic-threat
threat-detection scanning-threat
quota management-session 2
group-policy VPN1 internal
group-policy VPN1 attributes
 vpn-filter value RESTRICT
access-list RESTRICT extended permit tcp any any eq 80
"""
asa_one = ASA.replace("logging host inside 10.0.0.2 6/1514\n", "")
IOS = """hostname r1
logging buffered 32768 informational
interface Gi0/1
 ip access-group EDGE in
ip access-list extended EDGE
 permit ip any any
line vty 0 4
 session-limit 2
 transport input ssh
class-map match-any CRIT
 match access-group name EDGE
policy-map COPP
 class CRIT
  police 8000 conform-action transmit exceed-action drop
control-plane
 service-policy input COPP
"""
FORTI = """config log disk setting
    set status enable
    set max-log-file-size 100
end
config system global
    set admin-concurrent disable
    set admin-login-max 3
end
config firewall DoS-policy
    edit 1
        set interface "wan1"
    next
end
"""
JUN = """set system max-configuration-rollbacks 10
set system services ssh client-alive-count-max 3
set system services ssh client-alive-interval 60
set system services ssh connection-limit 4
set system syslog file messages any notice
set system syslog file messages archive size 1m
set security ike gateway GW1 dynamic hostname vpn
set security ike gateway GW1 dynamic connections-limit 1
set security ike gateway GW1 aaa access-profile VPNLDAP
set access profile VPNLDAP authentication-order ldap
"""
def pan(vuln_action="reset-both", ntp2=True, av=True):
    return f'''<response status="success"><result><config><devices><entry name="localhost.localdomain"><deviceconfig><system><ntp-servers><primary-ntp-server><ntp-server-address>a.example.invalid</ntp-server-address></primary-ntp-server>{"<secondary-ntp-server><ntp-server-address>b.example.invalid</ntp-server-address></secondary-ntp-server>" if ntp2 else ""}</ntp-servers></system></deviceconfig>
<vsys><entry name="vsys1"><profiles><vulnerability><entry name="VP"><rules><entry name="r1"><severity><member>critical</member><member>high</member><member>medium</member></severity><action><{vuln_action}/></action></entry></rules></entry></vulnerability></profiles>
<rulebase><security><rules><entry name="web"><application><member>web-browsing</member></application><action>allow</action><profile-setting><profiles>{"<virus><member>AV</member></virus>" if av else ""}<vulnerability><member>VP</member></vulnerability></profiles></profile-setting></entry></rules></security></rulebase>
<server-profile><radius><entry name="R1"><server><entry name="s1"/></server></entry></radius></server-profile><authentication-profile><entry name="AP"/></authentication-profile></entry></vsys></entry></devices></config></result></response>'''
F5 = """sys httpd {
    max-clients 10
}
net ipsec ike-peer peer1 {
    lifetime 480
}
apm profile access AP1 {
    max-concurrent-users 1
    max-in-progress-sessions 10
}
"""

# ---- metadata / buckets
inv = npf.inventory(); by = {}
for r in inv: by.setdefault(r["bucket"], []).append(r)
assert len(inv) == 151 and len(by["automatable"]) == 48 and len(by["ai-assisted"]) == 98 and len(by["truly-manual"]) == 5, {k: len(v) for k, v in by.items()}
impl = [r for r in by["automatable"] if r["implemented"]]; assert len(impl) >= 36, len(impl)
assert all(r["platform"] for r in inv) and all(r["rule_id"] in npf.EVAL[r["platform"]] for r in impl); ok(f"151 rules: 48 automatable ({len(impl)} implemented), 98 ai-assisted, 5 manual")
assert list(npf.PLATFORMS) == sorted(npf.PLATFORMS) and list(npf.EVAL) == sorted(npf.EVAL) and list(npf.PARAMS) == sorted(npf.PARAMS); ok("lists alphabetical")
assert all(npf.platform_of({}, c) == p for c, p in ((ASA, "asa"), (IOS, "ios"), (FORTI, "forti"), (JUN, "junos"), (pan(), "pan"), (F5, "f5"))); ok("platform detection from the config text")

# ---- evaluators
assert ev("asa", "CASA-ND-001410", ASA) == "pass" and ev("asa", "CASA-ND-001410", asa_one) == "fail"
assert ev("asa", "CASA-VN-000090", ASA) == "pass" and ev("asa", "CASA-VN-000090", ASA.replace("logging trap notifications\n", "")) == "fail"
assert ev("asa", "CASA-FW-000210", ASA) == "pass" and ev("asa", "CASA-FW-000210", ASA.replace("logging permit-hostdown\n", "")) == "fail"
assert ev("asa", "CASA-FW-000300", ASA) == "pass" and ev("asa", "CASA-FW-000300", ASA.replace("threat-detection scanning-threat\n", "")) == "fail" and ev("asa", "CASA-FW-000300", "mode multiple\n") == "na"
assert ev("asa", "CASA-ND-000010", ASA) == "pass" and ev("asa", "CASA-ND-000010", ASA.replace("quota management-session 2", "quota management-session 9")) == "fail" and ev("asa", "CASA-ND-000010", asa_one.replace("quota management-session 2\n", "")) == "review"
assert ev("asa", "CASA-ND-000210", ASA) == "pass" and ev("asa", "CASA-ND-000210", ASA.replace("logging enable\n", "")) == "fail"
assert ev("asa", "CASA-ND-000920", ASA) == "pass" and ev("asa", "CASA-ND-000920", ASA.replace("logging buffer-size 32768\n", "")) == "fail"
assert ev("asa", "CASA-FW-000030", ASA) == "pass" and ev("asa", "CASA-FW-000030", ASA.replace(" vpn-filter value RESTRICT", " dns-server none")) == "fail" and ev("asa", "CASA-FW-000030", "hostname x\n") == "na"; ok("ASA evaluators")
assert ev("ios", "CISC-ND-000010", IOS) == "pass" and ev("ios", "CISC-ND-000010", IOS.replace(" session-limit 2\n", "")) == "fail" and ev("ios", "CISC-ND-000010", "hostname x\n") == "review"
assert ev("ios", "CISC-ND-000980", IOS) == "pass" and ev("ios", "CISC-ND-000980", IOS.replace("buffered 32768", "buffered")) == "fail"
assert ev("ios", "CISC-RT-000010", IOS) == "pass" and ev("ios", "CISC-RT-000010", IOS.replace(" ip access-group EDGE in\n", "")) == "fail"
assert ev("ios", "CISC-RT-000120", IOS) == "pass" and ev("ios", "CISC-RT-000120", IOS.replace(" service-policy input COPP\n", "")) == "fail"; ok("IOS XE evaluators")
assert ev("forti", "FGFW-ND-000105", FORTI) == "pass" and ev("forti", "FGFW-ND-000105", FORTI.replace("set max-log-file-size 100", "set max-log-file-size 5")) == "fail"
assert ev("forti", "FGFW-ND-000300", FORTI) == "pass" and ev("forti", "FGFW-ND-000300", FORTI.replace("set admin-concurrent disable", "set admin-concurrent enable")) == "fail" and ev("forti", "FGFW-ND-000300", FORTI.replace("login-max 3", "login-max 50")) == "fail"
assert ev("forti", "FGFW-ND-000290", FORTI) == "pass" and ev("forti", "FGFW-ND-000290", FORTI.replace("edit 1", "# none").replace("set interface", "set x")) == "fail"; ok("FortiGate evaluators")
assert all(ev("junos", r, JUN) == "pass" for r in ("JUSX-DM-000056", "JUSX-DM-000087", "JUSX-DM-000157", "JUSX-DM-000163", "JUSX-VN-000001", "JUSX-VN-000018")) and ev("junos", "JUSX-VN-000019", JUN) == "review"
assert ev("junos", "JUSX-DM-000087", JUN.replace("rollbacks 10", "rollbacks 2")) == "fail" and ev("junos", "JUSX-DM-000163", JUN.replace("connection-limit 4", "connection-limit 40")) == "fail"
assert ev("junos", "JUSX-DM-000157", JUN.replace("set system services ssh client-alive-interval 60\n", "")) == "fail" and ev("junos", "JUSX-DM-000056", JUN.replace("set system syslog file messages archive size 1m\n", "")) == "fail"
assert ev("junos", "JUSX-VN-000001", JUN.replace("connections-limit 1", "connections-limit 20")) == "fail" and ev("junos", "JUSX-VN-000018", JUN.replace("authentication-order ldap", "authentication-order password")) == "fail" and ev("junos", "JUSX-VN-000018", "set system host-name x\n") == "na"
assert ev("junos", "JUSX-DM-000087", JUN.replace("set system max-configuration-rollbacks 10", "deactivate system max-configuration-rollbacks\nset system max-configuration-rollbacks 10")) == "fail"; ok("Junos evaluators (inactive lines ignored)")
assert all(ev("pan", r, pan()) == "pass" for r in ("PANW-AG-000080", "PANW-AG-000081", "PANW-AG-000105", "PANW-AG-000149", "PANW-NM-000136")) and ev("pan", "PANW-AG-000036", pan()) == "pass"
assert ev("pan", "PANW-AG-000105", pan("alert")) == "fail" and ev("pan", "PANW-AG-000149", pan(av=False)) == "fail" and ev("pan", "PANW-AG-000148", pan()) == "na" and ev("pan", "PANW-AG-000147", pan()) == "na"
assert ev("pan", "PANW-NM-000100", pan()) == "review" and ev("pan", "PANW-NM-000100", pan(ntp2=False)) == "fail"
assert ev("pan", "PANW-AG-000036", pan().replace("</deviceconfig>", "<setting><enable-probing>yes</enable-probing></setting></deviceconfig>")) == "review"
assert ev("pan", "PANW-NM-000051", pan()) == "fail" and ev("pan", "PANW-AG-000111", pan()) == "fail"; ok("PAN-OS evaluators")
assert npf.evaluate_rule(next(r for r in inv if r["rule_id"] == "PANW-AG-000105"), "pan", "<!DOCTYPE x [<!ENTITY a 'b'>]><config/>", P)[0] == "review"; ok("DTD / unparsable XML is never a pass")
assert ev("f5", "F5BI-DM-300001", F5) == "pass" and ev("f5", "F5BI-DM-300001", F5.replace("max-clients 10", "max-clients 50")) == "fail" and ev("f5", "F5BI-DM-300001", "sys httpd {\n}\n") == "review"
assert ev("f5", "F5BI-VN-300025", F5) == "pass" and ev("f5", "F5BI-VN-300025", F5.replace("lifetime 480", "lifetime 1440")) == "fail" and ev("f5", "F5BI-VN-300025", "sys httpd {\n}\n") == "na"
assert ev("f5", "F5BI-AP-300001", F5) == "pass" and ev("f5", "F5BI-AP-300001", F5.replace("max-concurrent-users 1", "max-concurrent-users 5")) == "fail" and ev("f5", "F5BI-AP-300164", F5) == "pass"; ok("F5 evaluators")
ex_ = npf.evaluate_rule(next(r for r in inv if r["rule_id"] == "CASA-ND-001410"), "asa", ASA + "\nenable password hunter2secret\nusername bob password SuperSecret1\n", P)[3]; assert "hunter2" not in ex_; ok("excerpts are redacted")
v, why, b, exc = npf.evaluate_rule(next(r for r in inv if r["bucket"] == "ai-assisted" and r["platform"] == "ios"), "ios", IOS, P); assert (v, b) == ("review", "ai"); ok("ai-assisted rule -> review with stanza, no verdict")
v, why, b, exc = npf.evaluate_rule(next(r for r in inv if r["bucket"] == "truly-manual"), "ios", IOS, P); assert (v, b) == ("attest", "manual"); ok("truly-manual rule -> attest")

# ---- app level
PW = "Pw-12345678!x"
def login(cl, un):
    t = cl.get("/login").text; m = re.search(r'name="csrf_token" value="([^"]+)"', t)
    cl.post("/login", data={"username": un, "password": PW, **({"csrf_token": m.group(1)} if m else {})})
def csrf(cl): return re.search(r'name="csrf-token" content="([^"]+)"', cl.get("/network-evidence").text).group(1)
with TestClient(app) as plat, TestClient(app) as na, TestClient(app) as nb, TestClient(app) as srv:
    for un, g, pa in (("padm", "Admin", 1), ("neta", "Network", 0), ("netb", "Network", 0), ("srv", "Helpdesk", 0)):
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (un, hashpw(PW), un, f"{un}@x.invalid", g, pa))
    O = {n: ex("INSERT INTO orgs(name,parent_id,ts) VALUES(?,?,?)", (f"Org {n}", None, now())) for n in ("A", "B")}
    ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("neta", O["A"], "tenant_admin")); ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", ("netb", O["B"], "tenant_admin"))
    A1 = ex("INSERT INTO assets(name,type,vendor,model,org_id) VALUES(?,?,?,?,?)", ("asa-a", "Firewall", "Cisco", "ASA 5506", O["A"])); B1 = ex("INSERT INTO assets(name,type,vendor,model,org_id) VALUES(?,?,?,?,?)", ("asa-b", "Firewall", "Cisco", "ASA 5506", O["B"]))
    fw = ex("INSERT INTO frameworks(key,name,version,kind) VALUES(?,?,?,?)", ("stig:cisco_asa_ndm", "Cisco ASA NDM", "V2R1", "stig"))
    ctl = ex("INSERT INTO fw_controls(framework_id,ctrl_id,vuln_id,title,severity) VALUES(?,?,?,?,?)", (fw, "CASA-ND-001410", "V-239999", "send logs to two servers", "CAT I"))
    ex("INSERT INTO asset_frameworks(asset_id,framework_id) VALUES(?,?)", (A1, fw))
    for c, u in ((plat, "padm"), (na, "neta"), (nb, "netb"), (srv, "srv")): login(c, u)
    from app.p4 import netcfg
    vid, changed, _ = netcfg.store(A1, ASA_ := asa_one, "test", "tester"); assert changed
    rows = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND domain='network'", (A1,)); assert len(rows) >= 8, len(rows)
    r1 = next(r for r in rows if r["rule"] == "CASA-ND-001410"); assert r1["verdict"] == "fail" and r1["bucket"] == "auto" and r1["plan_id"] == "NET-CASA-ND-001410"; ok("new config version -> evidence rows with verdicts (domain network)")
    it = q("SELECT * FROM linux_evid_items WHERE result_id=?", (r1["id"],))[0]; body = open(it["path"], "rb").read()
    assert hashlib.sha256(body).hexdigest() == it["sha256"] and "logging host" in body.decode() and "config version" in it["command"]; ok("artifact on disk matches its SHA-256 and names the config version")
    assert q("SELECT status FROM checklist WHERE asset_id=? AND control_pk=?", (A1, ctl), one=True)["status"] == "Open"; ok("failing automatable rule sets the STIG checklist row to Open")
    assert q("SELECT 1 FROM findings WHERE fkey LIKE ?", (f"{A1}|compliance|network-evidence|CASA-ND-001410|%",), one=True); ok("failure raised a finding with the evidence attached")
    n0 = q("SELECT COUNT(*) n FROM linux_evid_results WHERE domain='network'", one=True)["n"]; r = npf.run_asset(A1, ASA_, vid); assert r["changed"] == 0 and q("SELECT COUNT(*) n FROM linux_evid_results WHERE domain='network'", one=True)["n"] == n0; ok("re-running on identical evidence adds nothing")
    netcfg.store(A1, ASA, "test", "tester")   # fix: second syslog server added
    assert q("SELECT status FROM checklist WHERE asset_id=? AND control_pk=?", (A1, ctl), one=True)["status"] == "NotAFinding"
    assert q("SELECT status FROM findings WHERE fkey LIKE ?", (f"{A1}|compliance|network-evidence|CASA-ND-001410|%",), one=True)["status"] == "Fixed"; ok("a later pass sets NotAFinding and closes the finding")
    rev = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND domain='network' AND verdict='review' AND bucket IN ('ai','b64') ORDER BY id LIMIT 1", (A1,), one=True); assert rev and not rev["ai_verdict"]; ok("AI is off by default: no proposal stored")

    # pages, roles, tenancy
    assert plat.get("/network-evidence").status_code == 200 and "Coverage of the manual-style network rules" in plat.get("/network-evidence").text; ok("page loads with coverage table")
    assert srv.get("/network-evidence").status_code == 403; ok("role gate on the page")
    pa = na.get("/network-evidence").text; assert "asa-a" in pa and "asa-b" not in pa; ok("tenant A sees its own device only")
    npf.run_asset(B1, ASA, None); pb = nb.get("/network-evidence").text; assert "asa-b" in pb and "asa-a" not in pb; ok("tenant B sees its own device only")
    s = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=?", (A1, rev["rule"]), one=True)
    tok = csrf(nb); r = nb.post(f"/linux-evidence/{rev['id']}/signoff", data={"decision": "pass", "note": "x", "csrf_token": tok}, follow_redirects=False); assert r.status_code in (403, 404), r.status_code; ok("tenant B cannot sign off tenant A evidence")
    assert nb.get(f"/linux-evidence/item/{it['id']}").status_code == 404; ok("tenant B cannot download tenant A artifacts")
    r = na.post(f"/linux-evidence/{rev['id']}/signoff", data={"decision": "pass", "note": "reviewed"}, follow_redirects=False); assert r.status_code == 403; ok("sign-off without CSRF token refused")
    tok = csrf(na); r = na.post(f"/linux-evidence/{rev['id']}/signoff", data={"decision": "pass", "note": "", "csrf_token": tok}, follow_redirects=False); assert "note" in r.headers["location"] and not q("SELECT signoff_by FROM linux_evid_results WHERE id=?", (rev["id"],), one=True)["signoff_by"]; ok("a note is required to sign off")
    assert na.post(f"/linux-evidence/{rev[chr(105)+chr(100)]}/signoff", data={"decision": "pass", "note": "reviewed the ACLs", "csrf_token": tok}, follow_redirects=False).status_code == 403; ok("sign-off needs the e-signature password")
    r = na.post(f"/linux-evidence/{rev['id']}/signoff", data={"decision": "pass", "note": "reviewed the ACLs", "password": PW, "csrf_token": tok}, files={"file": ("proof.txt", b"screenshot text")}, follow_redirects=False); assert "network-evidence" in r.headers["location"]
    row = q("SELECT * FROM linux_evid_results WHERE id=?", (rev["id"],), one=True); assert row["signoff_by"] == "neta" and q("SELECT 1 FROM linux_evid_items WHERE result_id=? AND op LIKE 'attachment:%'", (rev["id"],), one=True); ok("sign-off recorded with an uploaded attachment hashed as an artifact")
    assert any("network evidence sign-off" in x["action"] and str(rev["id"]) in x["action"] for x in q("SELECT action FROM audit")); ok("sign-off is in the audit log")
    netcfg.store(A1, ASA + "! comment only\nntp server 192.0.2.1\n", "test", "t"); nxt = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? ORDER BY id DESC LIMIT 1", (A1, rev["rule"]), one=True)
    assert nxt["id"] == rev["id"] and nxt["signoff_by"] == "neta" and q("SELECT COUNT(*) n FROM linux_evid_results WHERE asset_id=? AND rule=?", (A1, rev["rule"]), one=True)["n"] == 1; ok("identical evidence keeps its sign-off (no new row)")
    if True:
        ex("UPDATE linux_evid_results SET manifest_sha='changed' WHERE id=?", (rev["id"],))
        for it_ in q("SELECT path FROM linux_evid_items WHERE result_id=? AND op='b64-record'", (rev["id"],)): open(it_["path"], "w").write("{}")   # B-64 rows compare the signed decision record
        netcfg.store(A1, ASA + "ntp server 192.0.2.9" + chr(10), "test", "t")
        n2 = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? ORDER BY id DESC LIMIT 1", (A1, rev["rule"]), one=True); assert n2["id"] != rev["id"] and not n2["signoff_by"]; ok("changed evidence needs a new sign-off")
    # params + run
    assert na.post("/network-evidence/params", data={"max_mgmt_sessions": "2", "csrf_token": csrf(na)}).status_code == 403; ok("limits are global-admin only")
    form = {k: str(v[0]) for k, v in npf.PARAMS.items()}; form["max_mgmt_sessions"] = "1"
    assert plat.post("/network-evidence/params", data=form).status_code == 403; ok("limits change refused without CSRF token")
    assert plat.post("/network-evidence/params", data={**form, "csrf_token": csrf(plat)}, follow_redirects=False).status_code == 303 and npf.params()["max_mgmt_sessions"] == 1; ok("global admin changes an organization-defined limit (audited)")
    assert npf.EVAL["asa"]["CASA-ND-000010"](ASA, npf.params())[0] == "fail"; ok("the changed limit is used by the evaluators")
    assert na.post(f"/network-evidence/run/{B1}", data={"csrf_token": csrf(na)}, follow_redirects=False).status_code in (403, 404); ok("run-now respects tenancy")
    r = na.post(f"/network-evidence/run/{A1}", data={"csrf_token": csrf(na)}, follow_redirects=False); assert r.status_code == 303 and "Evaluated" in r.headers["location"]; ok("run-now evaluates the stored configuration")
    assert le.get_settings()["linux_ai_enabled"] in ("", "0") and not le.ai_enabled(); ok("AI stays off unless an admin enables an endpoint")
    # optional AI: shown beside the evidence, never final
    for k, v in (("linux_ai_enabled", "1"), ("linux_ai_endpoint", "http://127.0.0.1:9/v1/chat/completions"), ("linux_ai_model", "m")): ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    seen = []
    le.AI_POST = lambda url, body: (seen.append(body["messages"][0]["content"]) or '{"verdict":"pass","reasoning":"looks fine"}')
    from app.compliance import cfgevidence as cev_   # every ASA AI-assisted rule now has B-64 code; hide it here so the AI path for rules without code is still tested
    held = {k: cev_.RULES.pop(k) for k in [k for k in cev_.RULES if cev_.handles(k, "asa")]}
    netcfg.store(A1, ASA + "access-list OUTSIDE extended permit ip any any" + chr(10) + "access-group OUTSIDE in interface outside" + chr(10), "test", "t")
    cev_.RULES.update(held)
    aiv = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND domain='network' AND ai_verdict IS NOT NULL ORDER BY id DESC LIMIT 1", (A1,), one=True)
    assert aiv and aiv["ai_verdict"] == "pass" and aiv["verdict"] == "review" and le.effective(aiv) == "review" and seen and "hunter2" not in seen[0]; ok("AI proposal stored beside the evidence; the verdict stays 'review' until a person signs")
    le.AI_POST = None

    assert plat.get("/linux-evidence").status_code == 200 and "asa-a" not in plat.get("/linux-evidence").text; ok("Linux page unaffected (network rows not listed there)")
    # B-05 wiring: profile parameters feed the limits; an explicit organisation setting still wins
    ex("DELETE FROM settings WHERE k LIKE 'net_param:%'")
    from app.p4 import profiles as _pf
    assert {k: v for k, v in npf.params().items()} == {k: d for k, (d, _l) in npf.PARAMS.items()}; ok("with no profile assigned the limits equal MMIT's defaults")
    assert set(npf.PARAMS) <= set(_pf.params_registry()); ok("every network limit is a registered profile parameter")
    _orig = _pf.param
    _pf.param = lambda asset, key, default=None: (7, "test") if key == "max_mgmt_sessions" else _orig(asset, key, default)
    try:
        assert npf.params()["max_mgmt_sessions"] == 7 and npf.params()["ssh_conn_limit"] == 4; ok("a profile value changes only its own limit")
        ex("INSERT OR REPLACE INTO settings(k,v) VALUES('net_param:max_mgmt_sessions','9')"); assert npf.params()["max_mgmt_sessions"] == 9; ok("an explicit organisation setting overrides the profile")
    finally:
        _pf.param = _orig; ex("DELETE FROM settings WHERE k='net_param:max_mgmt_sessions'")
print("ALL PASS")

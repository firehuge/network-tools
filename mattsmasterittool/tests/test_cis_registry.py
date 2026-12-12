"""CIS check registry (app.compliance.cischecks): synthetic FortiOS / PAN-OS configs only (no device or customer data)."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from app.compliance import cischecks as C

FGT = """#config-version=FGT61E-7.04.09-FW-build2829-250101:opmode=0:vdom=0
config system global
    set admin-sport 8443
    set admin-ssh-port 22
    set gui-cdn-usage enable
    set gui-display-hostname disable
end
config system interface
    edit "wan1"
        set role wan
        set allowaccess ping https
    next
    edit "internal"
        set role lan
        set allowaccess ping https ssh
    next
end
config system zone
    edit "z1"
        set intrazone allow
    next
end
config system admin
    edit "admin"
        set trusthost1 0.0.0.0 0.0.0.0
        set accprofile "super_admin"
    next
    edit "ops"
        set trusthost1 10.0.0.0 255.255.255.0
        set accprofile "prof_admin"
    next
end
config system api-user
    edit "svc"
        config trusthost
            edit 1
                set ipv4-trusthost 10.0.0.5 255.255.255.255
            next
        end
    next
end
config system ntp
    set ntpsync enable
    set type fortiguard
end
config system ha
    set mode standalone
end
config system csf
    set status disable
end
config log syslogd setting
    set status enable
    set mode reliable
    set enc-algorithm high
end
config application list
    edit "apps"
        set other-application-log enable
        set unknown-application-log enable
        set enforce-default-app-port enable
        config entries
            edit 1
                set category 2 6
                set action block
            next
        end
    next
end
config firewall policy
    edit 1
        set action accept
        set utm-status enable
        set service "HTTPS"
        set application-list "apps"
        set ips-sensor "default"
        set logtraffic all
    next
    edit 2
        set action accept
        set utm-status disable
        set service "ALL"
        set application-list "apps"
        set logtraffic disable
    next
    edit 3
        set action deny
        set internet-service-src enable
        set internet-service-src-name "Tor-Exit.Node" "Malicious-Malicious.Server"
    next
end
# MMIT_LICENSES antivirus=licensed ips=expired
"""

PAN = """# MMIT_SOURCE mode=full_xml
<response status="success"><result><config version="11.1.0"><devices><entry name="localhost.localdomain">
<deviceconfig><system><permitted-ip><entry name="10.0.0.0/24"/></permitted-ip><server-verification>yes</server-verification>
<update-schedule><threats><recurring><daily><at>01:00</at><action>download-and-install</action></daily></recurring></threats>
<anti-virus><recurring><daily><at>02:00</at><action>download-and-install</action></daily></recurring></anti-virus></update-schedule></system>
<setting><management><enable-log-high-dp-load>yes</enable-log-high-dp-load></management></setting></deviceconfig>
<network><profiles><interface-management-profile><entry name="mgmt"><https>yes</https><ssh>yes</ssh></entry>
<entry name="ping"><ping>yes</ping></entry></interface-management-profile>
<zone-protection-profile><entry name="zp"><flood><tcp-syn><enable>yes</enable><syn-cookies/></tcp-syn></flood><discard-ip-spoof>yes</discard-ip-spoof></entry></zone-protection-profile>
</profiles><ike><gateway><entry name="gw1"><protocol><version>ikev2</version><ikev2><pq><enable>no</enable></pq></ikev2></protocol></entry></gateway></ike></network>
<vsys><entry name="vsys1"><zone><entry name="untrust"><network><zone-protection-profile>zp</zone-protection-profile></network></entry>
<entry name="trust"><enable-user-identification>yes</enable-user-identification></entry></zone>
<profiles><virus><entry name="av1"><decoder><entry name="ftp"><action>reset-both</action><wildfire-action>reset-both</wildfire-action><mlav-action>reset-both</mlav-action></entry>
<entry name="http"><action>reset-both</action><wildfire-action>reset-both</wildfire-action><mlav-action>reset-both</mlav-action></entry>
<entry name="http2"><action>reset-both</action><wildfire-action>reset-both</wildfire-action><mlav-action>reset-both</mlav-action></entry>
<entry name="smb"><action>reset-both</action><wildfire-action>reset-both</wildfire-action><mlav-action>reset-both</mlav-action></entry>
<entry name="smtp"><action>reset-both</action><wildfire-action>reset-both</wildfire-action><mlav-action>default</mlav-action></entry></decoder></entry></virus>
<spyware><entry name="as1"><rules><entry name="r"><severity><member>critical</member><member>high</member></severity><action><reset-both/></action></entry></rules></entry></spyware></profiles>
<profile-group><entry name="pg"><virus><member>av1</member></virus><spyware><member>as1</member></spyware></entry></profile-group>
<rulebase><security><rules>
<entry name="out"><from><member>trust</member></from><to><member>untrust</member></to><service><member>application-default</member></service><action>allow</action><profile-setting><group><member>pg</member></group></profile-setting></entry>
<entry name="any-svc"><from><member>trust</member></from><to><member>trust</member></to><service><member>any</member></service><action>allow</action></entry>
<entry name="off"><to><member>untrust</member></to><service><member>any</member></service><action>allow</action><disabled>yes</disabled></entry>
</rules></security>
<default-security-rules><rules><entry name="interzone-default"><action>deny</action><log-end>yes</log-end></entry></rules></default-security-rules></rulebase>
</entry></vsys></entry></devices></config></result></response>
# MMIT_SUPPLEMENT pan-licenses
<response status="success"><result><licenses><entry><feature>Threat Prevention</feature><expired>no</expired></entry><entry><feature>DNS Security</feature><expired>yes</expired></entry></licenses></result></response>
"""

def run(vendor, cfg, key, ver):
    return {chk.ctrl_id: (chk, res) for _f, chk, res in C.evaluate(vendor, cfg, [{"id": 1, "key": key, "version": ver, "kind": "cis"}])}

f = run("fortinet", FGT, "cis:fortigate:1-0-1", "1.0.1")
R = lambda d, k: d[k][1].result
assert R(f, "1.2") == "MISMATCH", f["1.2"]
assert R(f, "1.3") == "MISMATCH" and "wan1: https" in " ".join(f["1.3"][1].lines)
assert R(f, "2.4.1") == "MISMATCH"                                   # default admin present
assert R(f, "2.4.2") == "MISMATCH" and "admin admin" in " ".join(f["2.4.2"][1].lines) and "svc" not in " ".join(f["2.4.2"][1].lines)
assert R(f, "2.4.7") == "MISMATCH"                                   # ssh port still 22
assert R(f, "2.1.11") == "MATCH" and R(f, "2.1.13") == "MATCH"
assert R(f, "2.1.4") == "MATCH"
assert R(f, "2.5.1") == "MISMATCH" and R(f, "2.5.2") == "NA"         # standalone -> sub checks N/A
assert R(f, "3.2") == "MISMATCH" and R(f, "3.4") == "MISMATCH" and R(f, "3.3") == "MATCH"
assert R(f, "4.1.2") == "MISMATCH" and "2" in f["4.1.2"][1].lines[-1]   # policy 2: utm-status disable
assert R(f, "4.5.1") == "MATCH" and R(f, "4.5.3") == "MATCH" and R(f, "4.5.2") == "MATCH"
assert R(f, "4.1.1") == "NA"                                         # IPS license expired -> not applicable
assert R(f, "5.2.1.1") == "MISMATCH"
assert R(f, "7.3.2") == "MATCH" and R(f, "7.3.3") == "MATCH"
assert R(f, "2.1.6") == "EVIDENCE" and "7.4.9" in f["2.1.6"][1].lines[0]
assert R(f, "6.1.1") == "NA" and R(f, "6.1.2") == "NA"               # no SSL-VPN section
assert R(f, "2.3.2") == "NA"
# status mapping: semi never auto-passes; human never sets status
chk = f["2.1.6"][0]; assert chk.mode == "semi" and C.status_for(chk, f["2.1.6"][1]) is None
assert C.status_for(f["4.1.1"][0], f["4.1.1"][1]) == "Not_Applicable"
assert C.status_for(f["1.2"][0], f["1.2"][1]) == "Open" and C.status_for(f["2.1.4"][0], f["2.1.4"][1]) == "NotAFinding"
# insufficient source never scores
part = run("fortinet", "config system global\n    set admintimeout 5\nend\n", "cis:fortigate:1-0-1", "1.0.1")
assert R(part, "1.2") == "NA" and R(part, "3.2") == "INSUFFICIENT" and C.status_for(part["3.2"][0], part["3.2"][1]) is None
# exact benchmark version only
assert run("fortinet", FGT, "cis:fortigate:1-0-1", "1.1.0") == {}
assert run("paloalto", FGT, "cis:fortigate:1-0-1", "1.0.1") == {}

p = run("paloalto", PAN, "cis:pan-os:1-2-0", "1.2.0")
assert R(p, "1.2.1") == "MATCH" and R(p, "1.2.2") == "MISMATCH" and R(p, "1.2.4") == "MATCH"
assert R(p, "1.1.3") == "MATCH" and R(p, "1.6.1") == "MATCH"
assert R(p, "1.7.1") == "MISMATCH"                                   # ikev2 gateway, PQ off, 11.1
assert R(p, "6.2") == "MISMATCH" and "any-svc" in " ".join(p["6.2"][1].lines) and "off" not in " ".join(p["6.2"][1].lines)
assert R(p, "6.5") == "MATCH"                                        # only rule to untrust has the group (spyware)
assert R(p, "6.1") == "MATCH" and R(p, "6.20") == "MISMATCH"         # smtp mlav-action default
assert R(p, "6.3") == "MISMATCH"                                     # medium not blocked
assert R(p, "6.25") == "NA"                                          # DNS Security license expired
assert R(p, "7.2") == "MISMATCH" and R(p, "7.4") == "MISMATCH"       # intrazone-default not logging
assert R(p, "6.15") == "MATCH" and R(p, "6.16") == "MISMATCH" and R(p, "6.18") == "MISMATCH"
assert R(p, "4.2") == "MATCH" and R(p, "4.1") == "MISMATCH"          # AV daily, not hourly
assert R(p, "2.3") == "MATCH" and R(p, "2.4") == "MISMATCH"
assert R(p, "3.1") == "MISMATCH" and R(p, "3.2") == "NA"
assert R(p, "1.2.5") == "MISMATCH"                                   # no service profile: default self-signed cert
assert R(p, "2.5") == "EVIDENCE" and C.status_for(p["2.5"][0], p["2.5"][1]) is None
assert R(p, "8.1") == "MISSING"
bad = run("paloalto", "<config><broken>", "cis:pan-os:1-2-0", "1.2.0")
assert all(r.result in ("INSUFFICIENT", "EVIDENCE") for _c, r in bad.values())

# registry inventory and counts
inv = C.inventory(); assert len({(r["framework_key"], r["ctrl_id"]) for r in inv}) == len(inv)
print("ALL CIS REGISTRY PASS", len(inv), "checks")

# XCCDF CIS labeling (Automated/Manual + recommendation number)
from app import content
X = b"""<?xml version="1.0"?><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="xccdf_org.cisecurity.benchmarks_benchmark_X"><title>CIS Test Benchmark</title><version>1.0.0</version>
<Group id="g1"><title>g</title>
<Rule id="xccdf_org.cisecurity.benchmarks_rule_1.1_Ensure_a" severity="medium"><title>Ensure a is set</title><check system="http://oval.mitre.org/XMLSchema/oval-definitions-5"><check-content-ref href="x.xml" name="oval:1"/></check></Rule>
<Rule id="xccdf_org.cisecurity.benchmarks_rule_1.2_Ensure_b" severity="medium"><title>Ensure b is reviewed</title></Rule>
<Rule id="xccdf_org.cisecurity.benchmarks_rule_1.3_Ensure_c" severity="medium"><title>Ensure c (Manual)</title><check system="sce"><check-content-ref href="c.sh"/></check></Rule>
</Group></Benchmark>"""
b = content.parse_xccdf(X, "cis")
got = {r["ctrl_id"]: (r["automated"], r["title"]) for r in b["rules"]}
assert got == {"1.1": ("Automated", "Ensure a is set"), "1.2": ("Manual", "Ensure b is reviewed"), "1.3": ("Manual", "Ensure c")}, got
assert b["title"] == "CIS Test Benchmark"
s = content.parse_xccdf(X.replace(b"CIS Test", b"STIG Test"), "stig")
assert all("automated" not in r for r in s["rules"])
print("ALL CIS XCCDF LABEL PASS")

# read-only collector view: FortiOS hides admin objects (empty accprofile block) -> admin checks INSUFFICIENT, not a false result
HID = FGT.replace("config system admin", "config system accprofile\nend\nconfig system admin")
h = run("fortinet", HID, "cis:fortigate:1-0-1", "1.0.1")
assert R(h, "2.4.1") == "INSUFFICIENT" and R(h, "2.4.2") == "INSUFFICIENT" and R(h, "2.4.3") == "EVIDENCE"
# version fallback from the asset's polled OS version
nov = {c.ctrl_id: r for _f, c, r in C.evaluate("fortinet", FGT.replace("#config-version", "#x"), [{"id": 1, "key": "cis:fortigate:1-0-1", "version": "1.0.1"}], os_version="FortiOS v7.4.9 build2829")}
assert "7.4.9" in nov["2.1.6"].lines[0]
# PAN license names as PAN-OS prints them ("Adv Threat Prevention")
p2 = run("paloalto", PAN.replace("<feature>Threat Prevention</feature>", "<feature>Adv Threat Prevention</feature>"), "cis:pan-os:1-2-0", "1.2.0")
assert R(p2, "6.24") != "NA" and R(p, "6.24") == "NA"
print("ALL CIS REGISTRY EDGE PASS")

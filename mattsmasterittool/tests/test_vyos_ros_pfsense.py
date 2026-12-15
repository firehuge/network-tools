"""VyOS, MikroTik RouterOS, pfSense: SSH exec collectors, compliance rules, identity parsing, rule retrieval parsers. Synthetic configs, no network."""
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
from app import scanner, agentless
from app.p4 import netcfg, fwrules, fwretrieve
from app.compliance.evaluate import evaluate_vendor_config
def ok(m): print("PASS", m)
def ev(v, cfg): return {x.id: x.result for x in evaluate_vendor_config(v, cfg)}
FULL = "# MMIT_SOURCE mode=full_cli\n"
BAD = ("MISSING", "MISMATCH")

VYOS_DEFAULT = """# MMIT_CMD /opt/vyatta/bin/vyatta-op-cmd-wrapper show configuration commands
set firewall group address-group MGMT address '192.0.2.10'
set firewall ipv4 input filter rule 10 action 'accept'
set firewall ipv4 input filter rule 10 destination port '22'
set firewall ipv4 input filter rule 10 protocol 'tcp'
set firewall ipv4 input filter rule 10 source group address-group 'MGMT'
set firewall ipv4 input filter rule 20 action 'jump'
set firewall ipv4 input filter rule 30 action 'drop'
set firewall ipv4 input filter rule 30 disable
set interfaces ethernet eth0 address '198.51.100.2/24'
set service ntp server time1.vyos.net
set service ssh
set system host-name 'vyos'
set system login user vyos authentication encrypted-password 'x'
set system syslog local facility all level 'info'
"""
VYOS_HARD = """set interfaces ethernet eth0 address '198.51.100.2/24'
set firewall ipv4 input filter default-action 'drop'
set service ntp server 192.0.2.123
set service ssh listen-address '198.51.100.2'
set service ssh disable-password-authentication
set system host-name 'edge-rtr1'
set system login banner pre-login 'Authorized use only'
set system login user ops authentication public-keys k type 'ssh-ed25519'
set system syslog remote 192.0.2.50 facility all level 'info'
"""
r = ev("vyos", FULL + VYOS_DEFAULT)
assert r["VYOS-01"] == "MATCH" and r["VYOS-04"] == "MATCH" and r["VYOS-02"]  in BAD and r["VYOS-08"]  in BAD and r["VYOS-10"]  in BAD and r["VYOS-09"]  in BAD, r
assert set(ev("vyos", FULL + VYOS_HARD).values()) == {"MATCH"}, ev("vyos", FULL + VYOS_HARD)
assert set(ev("vyos", VYOS_DEFAULT).values()) <= {"INSUFFICIENT", "ERROR"}; ok("VyOS: 10 checks score default vs hardened; unmarked collection -> INSUFFICIENT")

ROS_DEFAULT = """# MMIT_CMD /export terse
# 2026-11-29 22:26:34 by RouterOS 7.24.7
/interface bridge add name=lo0
/ip address add address=198.51.100.7/24 interface=ether1 network=198.51.100.0
/ip firewall address-list add address=192.0.2.10 list=MGMT
/ip firewall filter add action=accept chain=input comment="mgmt ssh" dst-port=22 protocol=tcp src-address-list=MGMT
/ip firewall filter add action=accept chain=forward ipsec-policy=in,ipsec
/ip firewall filter add action=passthrough chain=forward
/ip firewall filter add action=drop chain=input disabled=yes
/ip firewall nat add action=masquerade chain=srcnat out-interface=ether1
# MMIT_CMD /ip service export verbose terse
/ip service set telnet available-from="" disabled=no max-sessions=20 port=23 vrf=main
/ip service set ftp available-from="" disabled=no max-sessions=20 port=21 vrf=main
/ip service set www available-from="" disabled=no max-sessions=20 port=80 vrf=main
/ip service set ssh available-from="" disabled=no max-sessions=20 port=22 vrf=main
/ip service set api available-from="" disabled=no max-sessions=20 port=8728 vrf=main
/ip ssh set always-allow-password-login=no strong-crypto=no
/user settings set minimum-categories=0 minimum-password-length=0
/system ntp client set enabled=no mode=unicast servers="" vrf=main
/snmp set enabled=no trap-version=1
/ip neighbor discovery-settings set discover-interface-list=static mode=tx-and-rx
/tool mac-server set allowed-interface-list=all
/tool bandwidth-server set authenticate=yes enabled=yes max-sessions=100
/system logging action set 3 name=remote remote=0.0.0.0 remote-port=514 target=remote vrf=main
/system note set note="" show-at-cli-login=no show-at-login=yes
/user add comment="system default user" group=full name=admin
"""
ROS_HARD = """/interface bridge add name=lo0
/ip address add address=198.51.100.7/24 interface=ether1 network=198.51.100.0
/ip firewall filter add action=drop chain=input in-interface=ether1
/ip service set telnet available-from="" disabled=yes port=23
/ip service set ftp available-from="" disabled=yes port=21
/ip service set www available-from="" disabled=yes port=80
/ip service set ssh available-from=192.0.2.0/24 disabled=no port=22
/ip service set api available-from="" disabled=yes port=8728
/ip ssh set strong-crypto=yes
/user settings set minimum-password-length=15
/system ntp client set enabled=yes mode=unicast servers=192.0.2.123 vrf=main
/snmp set enabled=no
/ip neighbor discovery-settings set discover-interface-list=none
/tool mac-server set allowed-interface-list=none
/tool mac-server mac-winbox set allowed-interface-list=none
/tool bandwidth-server set enabled=no
/system logging action set 3 name=remote remote=192.0.2.50 remote-port=514 target=remote vrf=main
/system note set note="Authorized use only" show-at-login=yes
/user add group=full name=ops
"""
r = ev("mikrotik", FULL + ROS_DEFAULT)
for k in ("ROS-01", "ROS-02", "ROS-03", "ROS-04", "ROS-05", "ROS-06", "ROS-08", "ROS-12"): assert r[k]  in BAD, (k, r)
for k in ("ROS-07", "ROS-11"): assert r[k] == "MATCH", (k, r)
for k in ("ROS-09", "ROS-10", "ROS-13", "ROS-14", "ROS-15", "ROS-16"): assert r[k]  in BAD, (k, r)   # ROS-16: the only input drop rule is disabled
assert set(ev("mikrotik", FULL + ROS_HARD).values()) == {"MATCH"}, ev("mikrotik", FULL + ROS_HARD); ok("RouterOS: 16 checks score default vs hardened (verbose menus)")

PF = """# MMIT_CMD cat /conf/config.xml
<?xml version="1.0"?>
<pfsense><version>23.9</version>
<system><hostname>pfSense</hostname><timeservers>2.pfsense.pool.ntp.org</timeservers>
<webgui><protocol>https</protocol><loginautocomplete></loginautocomplete></webgui>
<ssh><enable>enabled</enable></ssh>
<user><name>admin</name><scope>system</scope><uid>0</uid></user></system>
<syslog><filterdescriptions>1</filterdescriptions></syslog>
<snmpd><syslocation></syslocation><rocommunity>public</rocommunity></snmpd>
<aliases><alias><name>MGMT</name><type>host</type><address>192.0.2.10 192.0.2.11</address></alias>
<alias><name>WEB</name><type>port</type><address>80 443</address></alias></aliases>
<filter>
<rule><tracker>100</tracker><type>pass</type><interface>lan</interface><ipprotocol>inet</ipprotocol><source><network>lan</network></source><destination><any></any></destination><descr><![CDATA[Default allow LAN]]></descr></rule>
<rule><tracker>101</tracker><type>pass</type><interface>wan</interface><protocol>tcp</protocol><source><address>MGMT</address></source><destination><network>wanip</network><port>443</port></destination><descr>gui</descr></rule>
<rule><tracker>102</tracker><type>block</type><interface>wan</interface><source><any/></source><destination><any/></destination><disabled></disabled></rule>
</filter>
<nat><rule><descr>x</descr></rule></nat>
</pfsense>
"""
PF_HARD = PF.replace("<loginautocomplete></loginautocomplete>", "<session_timeout>10</session_timeout>").replace("<ssh><enable>enabled</enable></ssh>", "<ssh><enable>enabled</enable><sshdkeyonly>enabled</sshdkeyonly></ssh>") \
    .replace("<syslog><filterdescriptions>1</filterdescriptions></syslog>", "<syslog><enable></enable><remoteserver>192.0.2.50</remoteserver></syslog>").replace("<uid>0</uid></user>", "<uid>0</uid><disabled></disabled></user>")
r = ev("pfsense", FULL + PF)
assert r["PFS-01"] == "MATCH" and r["PFS-04"] == "MATCH" and r["PFS-05"] == "MATCH" and r["PFS-07"] == "MATCH" and r["PFS-09"]  in BAD and r["PFS-02"]  in BAD and r["PFS-10"]  in BAD, r
assert ev("pfsense", FULL + PF.replace("<syslocation>", "<enable></enable><syslocation>"))["PFS-05"]  in BAD
assert set(ev("pfsense", FULL + PF_HARD).values()) == {"MATCH"}, ev("pfsense", FULL + PF_HARD); ok("pfSense: 10 checks score default vs hardened; SNMP enable detected")

# collection helpers
assert netcfg.normalize(ROS_DEFAULT).count("by RouterOS") == 0; ok("RouterOS export timestamp stripped (no drift noise)")
for v, body in (("vyos", VYOS_DEFAULT), ("mikrotik", ROS_DEFAULT), ("pfsense", PF)):
    assert netcfg.incomplete(v, body) is None and netcfg.incomplete(v, "Permission denied") ; assert v in netcfg.EXEC_CMDS and netcfg.METHODS[v] == ["ssh"]
assert [netcfg.guess_vendor({"vendor": x}) for x in ("Netgate pfSense", "VyOS", "MikroTik")] == ["pfsense", "vyos", "mikrotik"]
assert [scanner.device_vendor({"vendor": x}) for x in ("pfSense", "VyOS", "MikroTik RouterOS")] == ["pfsense", "vyos", "mikrotik"]; ok("vendor detection + completeness markers")
assert all(c.startswith(("/opt/vyatta/bin/vyatta-op-cmd-wrapper show ", "/export", "cat /conf/config.xml", "show configuration | display set")) or c.endswith(" export verbose terse") for v in netcfg.EXEC_CMDS for c in netcfg.EXEC_CMDS[v]); ok("collectors are read-only show/export/cat commands")
calls = []
class FakeSSH:
    def __init__(s): pass
    def load_host_keys(s, p): pass
    def set_missing_host_key_policy(s, p): pass
    def connect(s, *a, **k): calls.append(("connect", a, k))
    def exec_command(s, c, timeout=0):
        calls.append(c); import io
        return None, io.BytesIO(b"out:" + c.encode()), io.BytesIO(b"")
    def close(s): pass
import paramiko; real = paramiko.SSHClient; paramiko.SSHClient = FakeSSH
txt = netcfg.ssh_exec_many("192.0.2.1", 22, "u", "p", netcfg.EXEC_CMDS["mikrotik"]); paramiko.SSHClient = real
assert txt.count("# MMIT_CMD ") == len(netcfg.EXEC_CMDS["mikrotik"]) and "/ip service export verbose terse" in calls; ok("ssh_exec_many: one exec channel per command, labelled output")

# identity parsing
idv = agentless.parse_ssh_identity("vyos", "Version:          VyOS 2026.11.26-0016-rolling\nSystem type:      VMware guest\nHOSTNAME=vyos\n")
idr = agentless.parse_ssh_identity("mikrotik", "                   uptime: 19h59m4s\n                  version: 7.24.7 (long-term)\n               board-name: CHR VMware, Inc. VMware Virtual Platform\n  name: CHR\n")
idp = agentless.parse_ssh_identity("pfsense", "VERSION=2.9.2-RELEASE\nHOSTNAME=pfSense.home.arpa\nPLATFORM=pfSense\nARCH=amd64\n")
assert idv["version"] == "VyOS 2026.11.26-0016-rolling" and idv["hostname"] == "vyos" and idv["model"] == "VMware guest", idv
assert idr["version"] == "RouterOS 7.24.7" and idr["hostname"] == "CHR" and idr["model"].startswith("CHR"), idr
assert idp["version"] == "pfSense 2.9.2-RELEASE" and idp["hostname"] == "pfSense.home.arpa" and idp["model"] == "pfSense amd64", idp
assert all(v in agentless.VENDORS and agentless.VENDORS[v]["methods"][0] == "ssh" for v in ("vyos", "mikrotik", "pfsense")); ok("SSH identity parsing + Monitoring catalog entries")

# rule retrieval parsers
rules, a, g, s = fwrules.parse_vyos(VYOS_DEFAULT)
assert [x["id"] for x in rules] == ["input:10", "input:30"] and rules[0]["src"] == ["MGMT"] and rules[0]["svc"] == ["tcp/22"] and not rules[1]["enabled"] and g["MGMT"] == ["192.0.2.10"], rules
rules, a, g, s = fwrules.parse_routeros(ROS_DEFAULT)
assert len(rules) == 3 and rules[0]["name"] == "mgmt ssh" and rules[0]["src"] == ["MGMT"] and rules[0]["svc"] == ["tcp/22"] and rules[2]["action"] == "deny" and not rules[2]["enabled"] and g["MGMT"] == ["192.0.2.10"], rules
rules, a, g, s = fwrules.parse_pfsense(PF)
assert [x["id"] for x in rules] == ["pf:100", "pf:101", "pf:102"] and rules[1]["src"] == ["MGMT"] and rules[1]["svc"] == ["tcp/443"] and rules[0]["src"] == ["lan"] and not rules[2]["enabled"] and g["MGMT"] == ["192.0.2.10", "192.0.2.11"] and s["WEB"] == ["80", "443"], rules
for v, body, n in (("vyos", VYOS_DEFAULT, 2), ("mikrotik", ROS_DEFAULT, 3), ("pfsense", PF, 3)):
    fmt, _, stats, partial = fwretrieve.validate(v, body); assert stats["rules"] == n and stats["unresolved"] == 0, (v, stats, partial)
    assert v in fwretrieve.SUPPORTED and fwretrieve.device_info(v, fmt, body)
try: fwretrieve.validate("pfsense", "# MMIT_CMD cat /conf/config.xml\n<?xml version='1.0'?><pfsense><filter><rule>" + "x" * 50); raise SystemExit("truncated accepted")
except ValueError as e: assert "truncated" in str(e)
ok("rule retrieval: VyOS / RouterOS / pfSense parsed, nothing unresolved, truncated config refused")
# Regression (live TEST): the CLI-prompt filter stripped column-0 XML lines (</pfsense>, </config></result></response>),
# so every stored pfSense and PAN-OS XML backup was unparseable.
import xml.etree.ElementTree as ET
pan = '<response status="success"><result><config version="11.1.0">\n  <devices>\n    <entry name="localhost.localdomain"/>\n  </devices>\n</config></result></response>\n'
for body in (PF, pan):
    n = netcfg.normalize(body); ET.fromstring(n[n.find("<"):] if "<pfsense" not in n else n[n.find("<pfsense"):])
assert netcfg.normalize("fw01# \nadmin@pa-440> \nhostname x\n").strip() == "hostname x"; ok("normalize keeps XML closing-tag lines, still drops CLI prompts")
print("ALL VYOS ROS PFSENSE PASS")

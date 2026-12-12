"""Rule retrieval for Cisco IOS, F5 and FTD: parsers + validation. No network."""
import os, sys, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-fwv-"), "itops.db")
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
from app.p4 import fwretrieve as R, fwrules as W
def ok(m): print("PASS", m)
IOS = """version 17.18
hostname edge-rtr
!
object-group network MGMT
 host 192.0.2.10
 198.51.100.0 255.255.255.0
!
interface GigabitEthernet1
 ip address 192.0.2.1 255.255.255.0
 ip access-group EDGE-IN in
!
ip access-list extended EDGE-IN
 10 permit tcp object-group MGMT host 192.0.2.1 eq 22
 20 permit tcp any host 192.0.2.80 eq www
 30 deny ip any any log
access-list 110 permit udp 10.0.0.0 0.0.0.255 any eq 53
end
"""
fmt, body, st, partial = R.validate("cisco", IOS)
rules, addrs, groups, svcs = W.PARSERS[fmt](body)
assert fmt == "ios" and st["rules"] == 4 and st["unresolved"] == 0, (st, partial)
r = {x["id"]: x for x in rules}
assert r["EDGE-IN:10"]["src"] == ["MGMT"] and r["EDGE-IN:10"]["dst"] == ["192.0.2.1"] and r["EDGE-IN:10"]["svc"] == ["tcp/22"] and r["EDGE-IN:10"]["from"] == ["GigabitEthernet1:in"]
assert r["EDGE-IN:30"]["action"] == "deny" and r["EDGE-IN:30"]["svc"] == ["any"] and r["110:10"]["src"] == ["10.0.0.0/24"] and r["110:10"]["svc"] == ["udp/53"]
assert groups["MGMT"] == ["192.0.2.10", "198.51.100.0/24"] and not partial
ok("Cisco IOS: named + numbered extended ACLs, object-groups, wildcard masks, applied interface")
try: R.validate("cisco", "version 17\nhostname x\ninterface Gi1\n no shutdown\nend\n"); raise AssertionError
except ValueError as e: assert "no security policy rules" in str(e)
ok("Cisco with no ACLs -> refused (no empty analysis)")
F5 = """ltm virtual web-vs {
    destination 192.0.2.50:443
    ip-protocol tcp
    mask 255.255.255.255
    source 0.0.0.0/0
    vlans {
        external
    }
    vlans-enabled
}
ltm virtual fwd-vs {
    destination 10.255.143.0:any
    ip-forward
    mask 255.255.255.0
    source 10.255.153.0/24
    disabled
}
sys global-settings {
    hostname bigip.example
}
"""
fmt, body, st, partial = R.validate("f5", F5)
rules = {x["id"]: x for x in W.PARSERS[fmt](body)[0]}
assert fmt == "f5" and st["rules"] == 2 and not partial, (st, partial)
assert rules["web-vs"]["dst"] == ["192.0.2.50/32"] and rules["web-vs"]["svc"] == ["tcp/443"] and rules["web-vs"]["src"] == ["any"] and rules["web-vs"]["from"] == ["external"]
assert rules["fwd-vs"]["dst"] == ["10.255.143.0/24"] and rules["fwd-vs"]["src"] == ["10.255.153.0/24"] and rules["fwd-vs"]["svc"] == ["any"] and not rules["fwd-vs"]["enabled"]
assert R.device_info("f5", fmt, body) == "BIG-IP bigip.example"
ok("F5: virtual servers as allow rules (dest/mask, source, port, VLANs, disabled)")
FTD = """# MMIT_SOURCE mode=full_api
# MMIT_FTD_FDM export (read-only REST)
# version FTD 7.4.2-172 model Cisco Firepower Threat Defense for VMware
accesspolicy[0].defaultAction.action = DENY
accesspolicy[0].rule[0].destinationNetworks[0].name = web-srv
accesspolicy[0].rule[0].destinationPorts[0].name = HTTPS
accesspolicy[0].rule[0].destinationZones[0].name = dmz
accesspolicy[0].rule[0].name = Inside_DMZ
accesspolicy[0].rule[0].ruleAction = PERMIT
accesspolicy[0].rule[0].ruleId = 1
accesspolicy[0].rule[0].sourceNetworks = []
accesspolicy[0].rule[0].sourceZones[0].name = inside_zone
accesspolicy[0].rule[1].name = Block_All
accesspolicy[0].rule[1].ruleAction = DENY
accesspolicy[0].rule[1].ruleId = 2
networks[0].name = web-srv
networks[0].value = 192.0.2.80
tcpports[0].name = HTTPS
tcpports[0].port = 443
objectnat[0].rule[0].name = n1
"""
fmt, body, st, partial = R.validate("ftd", FTD)
rules = {x["name"]: x for x in W.PARSERS[fmt](body)[0]}
assert fmt == "ftd" and st["rules"] == 2 and st["unresolved"] == 0 and st["nat"] == 1 and not partial, (st, partial)
assert rules["Inside_DMZ"]["from"] == ["inside_zone"] and rules["Inside_DMZ"]["to"] == ["dmz"] and rules["Inside_DMZ"]["dst"] == ["web-srv"] and rules["Inside_DMZ"]["src"] == ["any"] and rules["Inside_DMZ"]["action"] == "allow"
assert rules["Block_All"]["action"] == "deny" and R.device_info("ftd", fmt, body).startswith("FTD 7.4.2")
ok("FTD: access rules with zones/networks/ports, objects resolve, NAT counted")
for v in ("cisco", "f5", "ftd"): assert v in R.SUPPORTED
print("ALL FWRETRIEVE VENDORS PASS")

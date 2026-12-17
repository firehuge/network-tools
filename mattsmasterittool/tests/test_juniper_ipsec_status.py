"""Juniper Junos (SRX / vSRX) IPsec status (read-only): Up / Down / Unknown from 'show security ike security-associations' and
'show security ipsec security-associations' (XML as SSH '| display xml' or NETCONF returns it, and plain text), plus the configured IKE gateways.
Up = IKE SA UP and an IPsec SA installed for the peer; Down = SA lists were read and the peer has no usable SA; Unknown = unreadable output
or no IKE gateway to that peer. Unknown is never counted as down. Fixtures use documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)."""
import os, sys, tempfile, pathlib
D = tempfile.mkdtemp(prefix="junos-ipsec-"); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
ROOT = pathlib.Path(__file__).resolve().parent.parent; sys.path.insert(0, str(ROOT))
from app.p4 import ipsecgen as G, monv2 as mv, topo, topoparse as TP, fwretrieve

def ok(m): print("PASS", m)

PEER_A, PEER_B, PEER_NONE = "198.51.100.241", "198.51.100.242", "203.0.113.77"

# ---- fixtures in the shape Junos 23.2 prints (cookies, SPIs and addresses are made up)
def ike_xml(rows):
    body = "".join(f"""        <ike-security-associations>
            <ike-sa-remote-address>{ip}</ike-sa-remote-address>
            <ike-sa-index>{idx}</ike-sa-index>
            <ike-sa-state>{st}</ike-sa-state>
            <ike-sa-initiator-cookie>{i:016x}</ike-sa-initiator-cookie>
            <ike-sa-responder-cookie>{i + 1:016x}</ike-sa-responder-cookie>
            <ike-sa-exchange-type>IKEv2</ike-sa-exchange-type>
        </ike-security-associations>
""" for i, (idx, st, ip) in enumerate(rows, 4096))
    return ('<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.2R2.21/junos">\n    <ike-security-associations-information junos:style="brief">\n'
            + body + '    </ike-security-associations-information>\n    <cli>\n        <banner></banner>\n    </cli>\n</rpc-reply>\n')

def ipsec_xml(blocks):
    out = ""
    for state, tidx, ip in blocks:
        out += f"        <ipsec-security-associations-block>\n            <sa-block-state>{state}</sa-block-state>\n"
        for d, spi in (("&lt;", "aa000001"), ("&gt;", "bb000002")):
            out += f"""            <ipsec-security-associations>
                <sa-direction>{d}</sa-direction>
                <sa-tunnel-index>{tidx}</sa-tunnel-index>
                <sa-spi>{spi}</sa-spi>
                <sa-aux-spi>0</sa-aux-spi>
                <sa-remote-gateway>{ip}</sa-remote-gateway>
                <sa-port>500</sa-port>
                <sa-protocol>ESP</sa-protocol>
                <sa-esp-encryption-algorithm>aes-gcm-256</sa-esp-encryption-algorithm>
                <sa-hmac-algorithm>None</sa-hmac-algorithm>
                <sa-hard-lifetime>3422</sa-hard-lifetime>
                <sa-virtual-system>root</sa-virtual-system>
            </ipsec-security-associations>
"""
        out += "        </ipsec-security-associations-block>\n"
    return ('<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.2R2.21/junos">\n    <ipsec-security-associations-information junos:style="brief">\n'
            f'        <total-active-tunnels>{len(blocks)}</total-active-tunnels>\n        <total-ipsec-sas>{len(blocks)}</total-ipsec-sas>\n'
            + out + '    </ipsec-security-associations-information>\n    <cli>\n        <banner></banner>\n    </cli>\n</rpc-reply>\n')

EMPTY_IKE = ike_xml([]); EMPTY_IPSEC = ipsec_xml([]).replace("<total-active-tunnels>0</total-active-tunnels>\n        <total-ipsec-sas>0</total-ipsec-sas>\n", "")
CFG = f"set security ike gateway PEER-A address {PEER_A}\nset security ike gateway PEER-B address {PEER_B}\n"

IKE_TXT_UP = f"""Index   State  Initiator cookie  Responder cookie  Mode           Remote Address   
7426143 UP     0000000000001000  0000000000001001  IKEv2          {PEER_B}  
7426154 UP     0000000000001002  0000000000001003  IKEv2          {PEER_A}  
"""
IPSEC_TXT_UP = f"""Total active tunnels: 2     Total Ipsec sas: 2
  ID    Algorithm       SPI      Life:sec/kb  Mon lsys Port  Gateway   
  <131074 ESP:aes-gcm-256/None aa000001 3423/ unlim - root 500 {PEER_A}  
  >131074 ESP:aes-gcm-256/None bb000002 3423/ unlim - root 500 {PEER_A}  
  <131073 ESP:aes-gcm-256/None aa000003 2746/ unlim - root 500 {PEER_B}  
  >131073 ESP:aes-gcm-256/None bb000004 2746/ unlim - root 500 {PEER_B}  
"""

# ---- XML (SSH '| display xml' / NETCONF)
two_up = ike_xml([(7426143, "UP", PEER_B), (7426154, "UP", PEER_A)]); two_sa = ipsec_xml([("up", 131074, PEER_A), ("up", 131073, PEER_B)])
st, det = G.parse_junos_sa(two_up, two_sa, CFG, PEER_A); assert st == "Up" and "131074" in det and "131073" not in det, (st, det); ok("Up (XML): IKE SA UP and IPsec SA installed for this peer only")
assert G.parse_junos_sa(two_up, two_sa, CFG, PEER_B)[0] == "Up"; ok("Up (XML): the other peer on the same device is judged on its own SAs")

dup = ike_xml([(7426154, "UP", PEER_A), (7426155, "UP", PEER_A), (7426143, "UP", PEER_B)])   # simultaneous initiate: two IKE SAs, one IPsec tunnel
st, det = G.parse_junos_sa(dup, two_sa, CFG, PEER_A); assert st == "Up" and "2 IKE SAs" in det and "131074" in det, (st, det)
ok("Up (XML): duplicate IKE SA to the same peer is still one Up tunnel")
assert G.parse_junos_sa(dup, two_sa, CFG, PEER_B)[0] == "Up"

st, det = G.parse_junos_sa(ike_xml([(1, "UP", PEER_A)]), ipsec_xml([("up", 131073, PEER_B)]), CFG, PEER_A); assert st == "Down" and "no IPsec SA" in det, (st, det); ok("Down (XML): IKE SA up but no IPsec SA for this peer")
st, det = G.parse_junos_sa(ike_xml([(1, "DOWN", PEER_A)]), EMPTY_IPSEC, CFG, PEER_A); assert st == "Down" and "DOWN" in det, (st, det); ok("Down (XML): IKE SA present but not UP")
st, det = G.parse_junos_sa(ike_xml([(1, "UP", PEER_B)]), ipsec_xml([("up", 131073, PEER_B)]), CFG, PEER_A); assert st == "Down" and det.startswith("no SA to"), (st, det); ok("Down (XML): peer is a configured gateway with no SA (other tunnels up)")
st, det = G.parse_junos_sa(EMPTY_IKE, EMPTY_IPSEC, CFG, PEER_A); assert st == "Down", (st, det); ok("Down (XML): both SA lists read and empty, gateway configured")
assert G.parse_junos_sa(EMPTY_IKE, EMPTY_IPSEC, "", PEER_A)[0] == "Down"; ok("Down (XML): empty SA lists with the gateway list unreadable still reads Down (SA lists were read)")
assert G.parse_junos_sa(ike_xml([(1, "UP", PEER_A)]), ipsec_xml([("down", 131074, PEER_A)]), CFG, PEER_A)[0] == "Down"; ok("Down (XML): IPsec block not in state up is not counted")
st, det = G.parse_junos_sa(EMPTY_IKE, EMPTY_IPSEC, CFG, PEER_NONE); assert st == "Unknown" and "no IKE gateway" in det, (st, det); ok("Unknown (XML): no IKE gateway to this peer is configured")

# ---- plain text fallback
st, det = G.parse_junos_sa(IKE_TXT_UP, IPSEC_TXT_UP, CFG, PEER_A); assert st == "Up" and "131074" in det, (st, det); ok("Up (text): brief 'show security' tables")
assert G.parse_junos_sa(IKE_TXT_UP, IPSEC_TXT_UP, CFG, PEER_B)[0] == "Up"
dup_txt = IKE_TXT_UP + f"7426155 UP     0000000000001004  0000000000001005  IKEv2          {PEER_A}  \n"
st, det = G.parse_junos_sa(dup_txt, IPSEC_TXT_UP, CFG, PEER_A); assert st == "Up" and "2 IKE SAs" in det, (st, det); ok("Up (text): duplicate IKE SA")
st, det = G.parse_junos_sa(IKE_TXT_UP, "Total active tunnels: 0     Total Ipsec sas: 0\n", CFG, PEER_A); assert st == "Down" and "no IPsec SA" in det, (st, det); ok("Down (text): IKE up, no IPsec SA")
st, det = G.parse_junos_sa("", "Total active tunnels: 0     Total Ipsec sas: 0\n", CFG, PEER_A); assert st == "Down", (st, det); ok("Down (text): no IKE output (Junos prints nothing) and zero active tunnels")
assert G.parse_junos_sa(IKE_TXT_UP.replace("UP  ", "DOWN"), "Total active tunnels: 0\n", CFG, PEER_A)[0] == "Down"

# ---- unreadable = Unknown, never Down
for label, a, b in (("empty output", "", ""), ("syntax error", "\nerror: syntax error: display\n", "\nerror: syntax error: display\n"),
                    ("permission", "error: permission denied\n", "error: permission denied\n"), ("not XML, not a table", "garbage\n", "garbage\n"),
                    ("truncated XML", two_up[:120], two_sa[:120])):
    st, det = G.parse_junos_sa(a, b, CFG, PEER_A); assert st == "Unknown" and mv.tunnel_is_down(st, [{"detail": det}]) is False, (label, st, det)
    ok(f"Unknown: {label} -> unknown, not down")
assert "syntax error" in G.parse_junos_sa("error: syntax error: display\n", "", "", PEER_A)[1]
st, det = G.parse_junos_sa("", two_sa, CFG, PEER_A); assert st == "Up", (st, det); ok("Up: IPsec list readable while the IKE list is not (an installed SA is what passes traffic)")

# ---- NETCONF framing: default namespace on rpc-reply, banner/prompt text around the XML (SSH)
ns = two_up.replace('<rpc-reply xmlns:junos=', '<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:junos=')
assert G.parse_junos_sa(ns, two_sa, CFG, PEER_A)[0] == "Up"; ok("Up: NETCONF default namespace on <rpc-reply>")
assert G.parse_junos_sa("{master:0}\n" + two_up + "svc@host> ", "{master:0}\n" + two_sa, CFG, PEER_A)[0] == "Up"; ok("Up: prompt and banner text around the XML")

# ---- real capture: 'deactivate security ipsec vpn <peer-B vpn>; commit' on a vSRX. The IPsec SA for that peer is gone at once, but the
# IKE SA to it lingers UP (orphan). The tunnel is not passing traffic, so this must read Down, while the other peer stays Up.
CAP_IKE_TXT = f"""Index   State  Initiator cookie  Responder cookie  Mode           Remote Address   
7426143 UP     8ad5d28ff4c1bb3a  45feb05614d62ed9  IKEv2          {PEER_B}  
7426154 UP     adce223800fca21d  b66682675b9ebafc  IKEv2          {PEER_A}  
"""
CAP_IPSEC_TXT = f"""  Total active tunnels: 1     Total Ipsec sas: 1
  ID    Algorithm       SPI      Life:sec/kb  Mon lsys Port  Gateway   
  <131074 ESP:aes-gcm-256/None dcc6955a 3091/ unlim - root 500 {PEER_A}  
  >131074 ESP:aes-gcm-256/None d3a49a7d 3091/ unlim - root 500 {PEER_A}  
"""
CAP_INACTIVE_TXT = "  Total inactive tunnels: 0\n  Total inactive tunnels with establish immediately: 0\n"
CAP_IKE_XML = ike_xml([(7426143, "UP", PEER_B), (7426154, "UP", PEER_A)]).replace("<banner></banner>", "<banner># commit confirmed will be rolled back in 5 minutes\n        </banner>")
CAP_IPSEC_XML = ipsec_xml([("up", 131074, PEER_A)]).replace("<banner></banner>", "<banner># commit confirmed will be rolled back in 5 minutes\n        </banner>")
CAP_INACTIVE_XML = ('<rpc-reply xmlns:junos="http://xml.juniper.net/junos/23.2R2.21/junos">\n    <ipsec-unestablished-tunnel-information junos:style="brief">\n'
                    '        <total-inactive-tunnels>0</total-inactive-tunnels>\n        <total-inactive-tunnels-with-establish-immediately>0</total-inactive-tunnels-with-establish-immediately>\n'
                    '    </ipsec-unestablished-tunnel-information>\n    <cli>\n        <banner># commit confirmed will be rolled back in 5 minutes\n        </banner>\n    </cli>\n</rpc-reply>\n')
for label, ike_o, ipsec_o in (("text", CAP_IKE_TXT, CAP_IPSEC_TXT), ("XML", CAP_IKE_XML, CAP_IPSEC_XML)):
    st, det = G.parse_junos_sa(ike_o, ipsec_o, CFG, PEER_B); assert st == "Down" and "no IPsec SA" in det, (label, st, det)
    assert mv.tunnel_is_down(st, [{"detail": det}]) is True
    assert G.parse_junos_sa(ike_o, ipsec_o, CFG, PEER_A)[0] == "Up", label
    ok(f"Down ({label}, real capture): vpn deactivated, orphan IKE SA still UP, no IPsec SA; the other tunnel stays Up")
assert G.junos_ike_rows(CAP_INACTIVE_XML) is None and G.junos_ipsec_rows(CAP_INACTIVE_XML) is None   # the inactive-tunnels reply is not an SA list: never mistaken for one
assert G.parse_junos_sa(CAP_INACTIVE_XML, CAP_INACTIVE_XML, CFG, PEER_B)[0] == "Unknown"
assert G.junos_ipsec_rows(CAP_INACTIVE_TXT) is None or G.junos_ipsec_rows(CAP_INACTIVE_TXT) == []
ok("inactive-tunnels reply (empty) is not treated as an SA list")

# ---- commands are read-only; wiring
for c in G.JUNOS_CMDS:
    assert c.startswith("show ") and not any(w in c for w in ("request ", "clear ", "configure", "commit", "restart", "delete", "set security ike gateway ")), c
assert G.JUNOS_CMDS[0].startswith("show security ike security-associations") and G.JUNOS_CMDS[1].startswith("show security ipsec security-associations")
ok("commands: three 'show' commands, none change anything")
src = (ROOT / "app/p4/ipsec.py").read_text(); assert '"juniper": list(G.JUNOS_CMDS)' in src and "G.parse_junos_sa(out.get(cmds[0]), out.get(cmds[1]), out.get(cmds[2]), peer_ip)" in src
ok("ipsec.check_side has a juniper branch")

# ---- topology: SSH_VENDORS and the read-only collector
assert "juniper" in topo.SSH_VENDORS and list(topo.SSH_VENDORS) == sorted(topo.SSH_VENDORS); ok("topo.SSH_VENDORS includes juniper, alphabetical")
assert list(topo.SSH_SETS) == sorted(topo.SSH_SETS) and set(topo.SSH_SETS) == set(topo.SSH_VENDORS); ok("topo.SSH_SETS covers every SSH vendor, alphabetical")
assert all(c.startswith("show ") for c in TP.JUNOS_CMDS)
ARP = """MAC Address       Address         Interface                Flags
00:5e:ff:00:00:01 192.0.2.1       fxp0.0                   none
00:5e:ff:00:00:02 198.51.100.241  ge-0/0/0.0               none
Total entries: 2
"""
TERSE = """Interface               Admin Link Proto    Local                 Remote
ge-0/0/0                up    up
ge-0/0/0.0              up    up   inet     198.51.100.200/24
sp-0/0/0.0              up    up   inet    
                                   inet6   
ge-0/0/1                down  down
fxp0                    up    up
fxp0.0                  up    up   inet     192.0.2.190/24
lo0                     up    up
lo0.190                 up    up   inet     203.0.113.190        --> 0/0
lo0.16384               up    up   inet     127.0.0.1           --> 0/0
lo0.16385               up    up   inet     10.0.0.1            --> 0/0
                                            10.0.0.16           --> 0/0
                                            128.0.0.1           --> 0/0
st0.1                   up    up   inet     203.0.113.191/30 
st0.2                   up    up   inet     203.0.113.192/30 
vlan                    up    down
"""
r = TP.parse_junos({TP.JUNOS_CMDS[0]: ARP, TP.JUNOS_CMDS[1]: TERSE})
assert r["arp"] == [{"ip": "192.0.2.1", "mac": "00:5e:ff:00:00:01", "port": "fxp0.0"}, {"ip": "198.51.100.241", "mac": "00:5e:ff:00:00:02", "port": "ge-0/0/0.0"}], r["arp"]
got = {(i["name"], i["ip"], i["prefix"]) for i in r["ifaces"]}
assert got == {("ge-0/0/0.0", "198.51.100.200", 24), ("fxp0.0", "192.0.2.190", 24), ("lo0.190", "203.0.113.190", None), ("st0.1", "203.0.113.191", 30), ("st0.2", "203.0.113.192", 30)}, got
ok("topology: Junos ARP table and interface addresses parsed; internal lo0 / sp-* addresses skipped")
assert TP.parse_junos({}) == {"lldp": [], "arp": [], "ifaces": [], "routes": []}

# ---- authorization: Junos is usable for read-only status without becoming a rule-retrieval vendor
assert "juniper" not in fwretrieve.SUPPORTED
asset = {"ip": "192.0.2.190", "org_id": 1, "id": 1}; conn = {"vendor": "juniper", "method": "ssh", "host": "192.0.2.190", "cred_id": None, "dc_id": None, "enabled": 1}
assert fwretrieve.check(asset, conn)[0] == "unsupported"; ok("rule retrieval still refuses Junos")
assert fwretrieve.authorize(asset, conn)[0] == "not_configured"; assert fwretrieve.authorize(asset, {**conn, "host": "198.51.100.9"})[0] == "unauthorized"
ok("authorize(): host must match the CMDB IP and a saved credential is required")
print("ALL JUNIPER IPSEC STATUS PASS")

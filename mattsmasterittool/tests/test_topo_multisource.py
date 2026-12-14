"""Multi-source topology (0.29.0) and its 0.29.1 filters, tiered layout, per-source toggles and Visio / Lucidchart exports: per-source storage, PAN-OS / FortiGate / F5 / FTD / IOS-XE / VyOS / MikroTik / pfSense parsers, stored-config
parsers, /30 + next-hop inference, Panorama template skipping, IPAM subnet hubs, IPsec (managed<->managed and external partner), demo exclusion,
dark-mode template variables, per-source banner, read-only connection planning. No device is contacted."""
import os, sys, re, json, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
from app.db import conn, SCHEMA, init2, init3, init4
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app import snmpv3; snmpv3.migrate()
from app.db import q, ex
from app.p4 import topo, topoparse as P
def ok(m): print("PASS", m)

# ---------------------------------------------------------------- parsers: device API / SSH output
PAN_LLDP = '<response status="success"><result><entry name="ethernet1/1"><neighbors><entry><chassis-id>00:11:22:33:44:55</chassis-id><port-id>Gi1/0/24</port-id><system-name>core-sw</system-name><management-address>10.20.0.2</management-address></entry></neighbors></entry></result></response>'
assert P.parse_panos("lldp", PAN_LLDP) == [{"local_port": "ethernet1/1", "remote_name": "core-sw", "remote_port": "Gi1/0/24", "remote_ip": "10.20.0.2"}]
PAN_ARP = '<response status="success"><result><entries><entry><status>c</status><ip>10.20.0.2</ip><mac>AA:BB:CC:DD:EE:01</mac><interface>ethernet1/1</interface></entry><entry><status>i</status><ip>10.20.0.9</ip><mac>(incomplete)</mac><interface>ethernet1/1</interface></entry></entries></result></response>'
assert P.parse_panos("arp", PAN_ARP) == [{"ip": "10.20.0.2", "mac": "aa:bb:cc:dd:ee:01", "port": "ethernet1/1"}]
PAN_IF = '<response><result><ifnet><entry><name>ethernet1/1</name><ip>10.20.0.1/30</ip></entry><entry><name>ethernet1/2</name><ip>N/A</ip></entry><entry><name>loopback.1</name><ip>10.9.9.1/32</ip></entry></ifnet></result></response>'
assert [(i["name"], i["ip"], i["prefix"]) for i in P.parse_panos("ifaces", PAN_IF)] == [("ethernet1/1", "10.20.0.1", 30), ("loopback.1", "10.9.9.1", 32)]
PAN_RT = '<response><result><entry><virtual-router>default</virtual-router><destination>0.0.0.0/0</destination><nexthop>10.20.0.2</nexthop><interface>ethernet1/1</interface></entry><entry><destination>10.20.0.0/30</destination><nexthop>0.0.0.0</nexthop><interface>ethernet1/1</interface></entry></result></response>'
assert P.parse_panos("routes", PAN_RT) == [{"dst": "0.0.0.0/0", "gw": "10.20.0.2", "iface": "ethernet1/1"}]
assert P.parse_panos("lldp", "not xml") == []
ok("PAN-OS LLDP / ARP / interfaces / routes parsers (incomplete ARP and connected routes dropped)")

FGT_L = {"results": [{"port": "port2", "neighbors": [{"system_name": "edge-sw", "port_id": "Gi0/1", "chassis_id": "aa"}]}]}
assert P.parse_fortigate("lldp", FGT_L) == [{"local_port": "port2", "remote_name": "edge-sw", "remote_port": "Gi0/1", "remote_ip": ""}]
assert P.parse_fortigate("arp", {"results": [{"ip": "10.30.0.2", "mac": "aa:bb:cc:00:00:02", "interface": "port2"}, {"ip": "10.30.0.3", "mac": "(incomplete)"}]}) == [{"ip": "10.30.0.2", "mac": "aa:bb:cc:00:00:02", "port": "port2"}]
fi = P.parse_fortigate("ifaces", {"results": {"port2": {"name": "port2", "ip": "10.30.0.1", "mask": 30}, "wan": {"name": "wan", "ip": "0.0.0.0", "mask": 0}, "lo": {"name": "lo", "ip": "10.9.0.1", "mask": "255.255.255.255"}}})
assert [(i["name"], i["prefix"]) for i in fi] == [("port2", 30), ("lo", 32)]
assert P.parse_fortigate("routes", {"results": [{"ip_mask": "0.0.0.0/0", "gateway": "10.30.0.2", "interface": "port2"}, {"ip_mask": "10.30.0.0/30", "gateway": "0.0.0.0", "interface": "port2"}]}) == [{"dst": "0.0.0.0/0", "gw": "10.30.0.2", "iface": "port2"}]
ok("FortiGate LLDP / ARP / interfaces (dict or list, mask forms) / routes parsers")

F5A = {"items": [{"name": "10.40.0.2", "ipAddress": "10.40.0.2", "macAddress": "aa:bb:cc:00:00:40", "vlan": "/Common/ext"}]}
assert P.parse_f5("arp", F5A) == [{"ip": "10.40.0.2", "mac": "aa:bb:cc:00:00:40", "port": "ext"}]
assert P.parse_f5("ifaces", {"items": [{"name": "self_ext", "address": "10.40.0.1/24", "vlan": "/Common/ext"}]}) == [{"name": "ext", "ip": "10.40.0.1", "prefix": 24}]
assert P.parse_f5("routes", {"items": [{"name": "default", "gw": "10.40.0.254", "network": "default"}, {"name": "r2", "network": "10.5.0.0/16"}]}) == [{"dst": "0.0.0.0/0", "gw": "10.40.0.254", "iface": ""}]
assert P.parse_ftd_ifaces({"items": [{"name": "inside", "ipv4": {"ipAddress": {"ipAddress": "10.50.0.1", "netmask": "255.255.255.0"}}}, {"name": "x"}]}) == [{"name": "inside", "ip": "10.50.0.1", "prefix": 24}]
assert P.parse_ftd_routes({"items": [{"iface": {"name": "outside"}, "networks": [{"name": "any-ipv4"}], "gateway": {"name": "gw1"}}]}, {"gw1": "10.50.0.254", "any-ipv4": "0.0.0.0/0"}) == [{"dst": "0.0.0.0/0", "gw": "10.50.0.254", "iface": "outside"}]
ok("F5 BIG-IP ARP / self IPs / routes and FTD interfaces / routes parsers")

IOS = {P.IOS_CMDS[0]: "Capability codes:\n    (R) Router, (B) Bridge\n\nDevice ID           Local Intf     Hold-time  Capability      Port ID\nsw1.lab             Gi1            120        B,R             Gi1/0/24\nvery-long-device-name.example.lab\n                    Gi2            100        R               Gi0/0/1\n\nTotal entries displayed: 2\n",
       P.IOS_CMDS[1]: "Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID\nsw1.lab          Gig 0/0/0         143        R S I       WS-C3560  Gig 0/0/24\n",
       P.IOS_CMDS[2]: "Protocol  Address          Age (min)  Hardware Addr   Type   Interface\nInternet  10.60.0.2               4   aabb.cc00.0001  ARPA   GigabitEthernet1\nInternet  10.60.0.1               -   aabb.cc00.0002  ARPA   GigabitEthernet1\n",
       P.IOS_CMDS[3]: "Interface              IP-Address      OK? Method Status                Protocol\nGigabitEthernet1       10.60.0.1       YES manual up                    up\nGigabitEthernet3       10.61.0.1       YES manual up                    up\n",
       P.IOS_CMDS[4]: "GigabitEthernet1 is up, line protocol is up\n  Internet address is 10.60.0.1/30\n",
       P.IOS_CMDS[5]: "Gateway of last resort is 10.60.0.2 to network 0.0.0.0\n\nS*    0.0.0.0/0 [1/0] via 10.60.0.2, GigabitEthernet1\n      10.0.0.0/8 is variably subnetted, 2 subnets, 2 masks\nC        10.60.0.0/30 is directly connected, GigabitEthernet1\n"}
r = P.parse_iosxe(IOS)
assert [(n["remote_name"], n["local_port"], n["remote_port"]) for n in r["lldp"]] == [("sw1.lab", "Gi1", "Gi1/0/24"), ("very-long-device-name.example.lab", "Gi2", "Gi0/0/1")], r["lldp"]
assert r["cdp"] == [{"local_port": "Gig0/0/0", "remote_name": "sw1.lab", "remote_port": "Gig0/0/24"}], r["cdp"]
assert [a["ip"] for a in r["arp"]] == ["10.60.0.2", "10.60.0.1"] and r["arp"][0]["mac"] == "aa:bb:cc:00:00:01"
assert {(i["ip"], i["prefix"]) for i in r["ifaces"]} == {("10.60.0.1", 30), ("10.61.0.1", None)}
assert r["routes"] == [{"dst": "0.0.0.0/0", "gw": "10.60.0.2", "iface": "GigabitEthernet1"}]
ok("IOS-XE LLDP (wrapped device id) / CDP / ARP / interface prefixes + brief fallback / routes")

W = P.VYOS_CMDS
VY = {W[0]: "Capability Codes: R - Router, B - Bridge\n                  D - Docsis, T - Telephone\n\nDevice ID   Local  Proto  Cap  Platform   Port ID\n----------  -----  -----  ---  ---------  -------\nsw1         eth0   LLDP   B    Cisco IOS  Gi1/0/3\n",
      W[1]: "Address       HWtype  HWaddress          Flags Mask  Iface\n10.70.0.2     ether   aa:bb:cc:00:00:07  C           eth1\n10.70.0.9             (incomplete)                     eth1\n",
      W[2]: "Codes: S - State, L - Link, u - Up, D - Down\nInterface  IP Address   S/L  Description\n---------  ----------   ---  -----------\neth0       10.70.0.1/30  u/u\n           fd00::1/64\neth1       10.71.0.1/24  u/u\nlo         127.0.0.1/8   u/u\n",
      W[3]: "S>* 0.0.0.0/0 [1/0] via 10.70.0.2, eth0, weight 1, 00:10:00\nC>* 10.70.0.0/30 is directly connected, eth0, 00:10:00\n"}
r = P.parse_vyos(VY)
assert r["lldp"] == [{"local_port": "eth0", "remote_name": "sw1", "remote_port": "Gi1/0/3"}], r["lldp"]
assert r["arp"] == [{"ip": "10.70.0.2", "mac": "aa:bb:cc:00:00:07", "port": "eth1"}], r["arp"]
assert [(i["name"], i["ip"], i["prefix"]) for i in r["ifaces"]] == [("eth0", "10.70.0.1", 30), ("eth1", "10.71.0.1", 24), ("lo", "127.0.0.1", 8)]
assert r["routes"] == [{"dst": "0.0.0.0/0", "gw": "10.70.0.2", "iface": "eth0"}]
ok("VyOS LLDP / ARP (incomplete dropped) / interfaces (IPv6 continuation ignored) / routes")

ROS = {P.ROS_CMDS[0]: ' 0 interface=ether1 address=10.80.0.2 address4=10.80.0.2 mac-address=AA:BB:CC:00:00:08 identity=edge-rtr platform=MikroTik interface-name=ether2 discovered-by=cdp,lldp,mndp\n 1 interface=ether1 mac-address=AA:BB:CC:00:00:09 identity=ap1 discovered-by=mndp\n',
       P.ROS_CMDS[1]: ' 0 D address=10.80.0.2 mac-address=AA:BB:CC:00:00:08 interface=ether1\n',
       P.ROS_CMDS[2]: ' 0   address=10.80.0.1/30 network=10.80.0.0 interface=ether1 actual-interface=ether1\n 1 X address=10.99.0.1/24 interface=ether3\n',
       P.ROS_CMDS[3]: ' 0 A S  dst-address=0.0.0.0/0 gateway=10.80.0.2 distance=1\n 1 A S  dst-address=10.5.0.0/16 gateway=ether1\n 2 X S  dst-address=10.6.0.0/16 gateway=10.80.0.3\n'}
r = P.parse_ros(ROS)
assert [n["remote_name"] for n in r["lldp"]] == ["edge-rtr"] and r["lldp"][0]["remote_port"] == "ether2" and [n["remote_name"] for n in r["mndp"]] == ["ap1"]
assert r["arp"] == [{"ip": "10.80.0.2", "mac": "aa:bb:cc:00:00:08", "port": "ether1"}]
assert [(i["ip"], i["prefix"]) for i in r["ifaces"]] == [("10.80.0.1", 30)], r["ifaces"]
assert r["routes"] == [{"dst": "0.0.0.0/0", "gw": "10.80.0.2", "iface": ""}], r["routes"]
ok("MikroTik neighbors (LLDP / MNDP split) / ARP / addresses / routes (disabled entries and interface gateways skipped)")

PF = {P.PFS_CMDS[0]: "? (10.90.0.2) at aa:bb:cc:00:00:0a on vtnet1 expires in 1100 seconds [ethernet]\n? (10.90.0.7) at (incomplete) on vtnet1 expires in 100 seconds [ethernet]\n",
      P.PFS_CMDS[1]: "vtnet0: flags=8963<UP,BROADCAST> metric 0 mtu 1500\n\tether 00:00:00:00:00:01\n\tinet 10.90.0.1 netmask 0xfffffffc broadcast 10.90.0.3\n\tinet6 fe80::1%vtnet0 prefixlen 64\nlo0: flags=8049<UP,LOOPBACK> metric 0 mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n",
      P.PFS_CMDS[2]: "Routing tables\n\nInternet:\nDestination        Gateway            Flags     Netif Expire\ndefault            10.90.0.2          UGS      vtnet0\n10.90.0.0/30       link#1             U        vtnet0\n\nInternet6:\nDestination Gateway Flags Netif Expire\ndefault fe80::2 UG vtnet0\n",
      P.PFS_CMDS[3]: "lldp.vtnet0.chassis.name=edge-sw\nlldp.vtnet0.port.ifname=Gi0/9\n"}
r = P.parse_pfsense(PF)
assert r["arp"] == [{"ip": "10.90.0.2", "mac": "aa:bb:cc:00:00:0a", "port": "vtnet1"}]
assert [(i["name"], i["prefix"]) for i in r["ifaces"]] == [("vtnet0", 30), ("lo0", 8)]
assert r["routes"] == [{"dst": "0.0.0.0/0", "gw": "10.90.0.2", "iface": "vtnet0"}]
assert r["lldp"] == [{"local_port": "vtnet0", "remote_name": "edge-sw", "remote_port": "Gi0/9"}]
ok("pfSense ARP / ifconfig (hex netmask) / IPv4 routes only / optional lldpctl")

# ---------------------------------------------------------------- parsers: stored configuration backups (offline)
PAN_CFG = '''<config version="11.1"><devices><entry name="localhost.localdomain"><network><interface><ethernet>
<entry name="ethernet1/1"><layer3><ip><entry name="10.20.0.1/30"/></ip></layer3></entry>
<entry name="ethernet1/2"><layer3><units><entry name="ethernet1/2.501"><ip><entry name="10.21.0.1/24"/></ip></entry></units></layer3></entry></ethernet>
<loopback><units><entry name="loopback.1"><ip><entry name="10.9.9.1"/></ip></entry></units></loopback></interface>
<virtual-router><entry name="default"><routing-table><ip><static-route><entry name="def"><destination>0.0.0.0/0</destination><nexthop><ip-address>10.20.0.2</ip-address></nexthop><interface>ethernet1/1</interface></entry>
<entry name="disc"><destination>10.7.0.0/16</destination><nexthop><discard/></nexthop></entry></static-route></ip></routing-table></entry></virtual-router></network></entry></devices></config>'''
r = P.config_panos(PAN_CFG)
assert [(i["name"], i["ip"], i["prefix"]) for i in r["ifaces"]] == [("ethernet1/1", "10.20.0.1", 30), ("ethernet1/2.501", "10.21.0.1", 24), ("loopback.1", "10.9.9.1", 32)], r["ifaces"]
assert r["routes"] == [{"dst": "0.0.0.0/0", "gw": "10.20.0.2", "iface": "ethernet1/1"}]
FG_CFG = '''#config-version=FGT61E-7.4.9
config system global
    set hostname "fw1"
end
config system interface
    edit "port1"
        set vdom "root"
        set ip 10.30.0.1 255.255.255.252
        config ipv6
            set ip6-address fd00::1/64
        end
    next
    edit "lo9"
        set ip 10.9.0.1 255.255.255.255
    next
    edit "wan"
        set mode dhcp
        set ip 0.0.0.0 0.0.0.0
    next
end
config router static
    edit 1
        set gateway 10.30.0.2
        set device "port1"
    next
    edit 2
        set dst 10.50.0.0 255.255.0.0
        set gateway 10.30.0.3
        set device "port1"
    next
end
'''
r = P.config_fortigate(FG_CFG)
assert [(i["name"], i["ip"], i["prefix"]) for i in r["ifaces"]] == [("port1", "10.30.0.1", 30), ("lo9", "10.9.0.1", 32)], r["ifaces"]
assert r["routes"] == [{"dst": "0.0.0.0/0", "gw": "10.30.0.2", "iface": "port1"}, {"dst": "10.50.0.0/16", "gw": "10.30.0.3", "iface": "port1"}], r["routes"]
VDOM = 'config global\nconfig system interface\n    edit "port1"\n        set ip 10.31.0.1 255.255.255.252\n    next\nend\nend\nconfig vdom\nedit root\nconfig router static\n    edit 1\n        set gateway 10.31.0.2\n    next\nend\nnext\nend\n'
r = P.config_fortigate(VDOM); assert r["ifaces"][0]["ip"] == "10.31.0.1" and r["routes"][0]["gw"] == "10.31.0.2", r
F5C = 'net self /Common/self_ext {\n    address 10.40.0.1/24\n    vlan /Common/ext\n}\nnet route /Common/default {\n    gw 10.40.0.254\n    network default\n}\n'
r = P.config_f5(F5C); assert r["ifaces"] == [{"name": "ext", "ip": "10.40.0.1", "prefix": 24}] and r["routes"] == [{"dst": "0.0.0.0/0", "gw": "10.40.0.254", "iface": ""}], r
CIS = 'hostname r1\n!\ninterface GigabitEthernet1\n ip address 10.60.0.1 255.255.255.252\n!\ninterface Loopback1\n ip address 10.9.1.1 255.255.255.255\n!\nip route 0.0.0.0 0.0.0.0 10.60.0.2\nip route 10.99.0.0 255.255.255.0 Null0 254\n'
r = P.config_cisco(CIS); assert [(i["name"], i["prefix"]) for i in r["ifaces"]] == [("GigabitEthernet1", 30), ("Loopback1", 32)] and r["routes"] == [{"dst": "0.0.0.0/0", "gw": "10.60.0.2", "iface": ""}], r
VYC = "set interfaces ethernet eth1 address '10.70.0.1/30'\nset interfaces ethernet eth1 vif 10 address '10.72.0.1/24'\nset interfaces dummy dum1 address '10.9.2.1/32'\nset protocols static route 0.0.0.0/0 next-hop '10.70.0.2'\n"
r = P.config_vyos(VYC); assert [i["name"] for i in r["ifaces"]] == ["eth1", "eth1.10", "dum1"] and r["routes"] == [{"dst": "0.0.0.0/0", "gw": "10.70.0.2", "iface": ""}], r
RSC = "# MMIT_CMD /export terse\n/ip address add address=10.80.0.1/30 interface=ether1 network=10.80.0.0\n/ip address add address=10.99.0.1/24 interface=ether9 disabled=yes\n/ip route add dst-address=0.0.0.0/0 gateway=10.80.0.2\n"
r = P.config_mikrotik(RSC); assert [(i["name"], i["prefix"]) for i in r["ifaces"]] == [("ether1", 30)] and r["routes"][0]["gw"] == "10.80.0.2", r
PFC = '<pfsense><interfaces><wan><if>vtnet0</if><ipaddr>10.90.0.1</ipaddr><subnet>30</subnet></wan><lan><if>vtnet1</if><ipaddr>dhcp</ipaddr></lan></interfaces><gateways><gateway_item><interface>wan</interface><gateway>10.90.0.2</gateway><name>WANGW</name></gateway_item></gateways><staticroutes><route><network>10.55.0.0/16</network><gateway>WANGW</gateway></route></staticroutes></pfsense>'
r = P.config_pfsense(PFC); assert r["ifaces"] == [{"name": "vtnet0", "ip": "10.90.0.1", "prefix": 30}] and {x["dst"] for x in r["routes"]} == {"0.0.0.0/0", "10.55.0.0/16"}, r
assert P.sniff_vendor(PFC) == "pfsense" and P.sniff_vendor(FG_CFG) == "fortinet" and P.sniff_vendor(VYC) == "vyos" and P.sniff_vendor(RSC) == "mikrotik" and P.sniff_vendor(PAN_CFG) == "paloalto"
ok("stored-config parsers: PAN-OS (sub-interfaces, /32 loopback, discard routes), FortiOS (vdom wrappers, nested config, dhcp 0.0.0.0), F5, IOS, VyOS, RouterOS (disabled), pfSense + vendor sniffing")

# ---------------------------------------------------------------- inference
def asset(name, ip, typ="Firewall", site="Lab", **kw):
    return ex("INSERT INTO assets(name,type,ip,site,demo,vendor,model) VALUES(?,?,?,?,?,?,?)", (name, typ, ip, site, kw.get("demo", 0), kw.get("vendor", ""), kw.get("model", "")))
fw = asset("fw1", "10.1.0.11"); rt = asset("rt1", "10.1.0.12", "Router"); pf = asset("pf1", "10.1.0.13"); srv = asset("srv1", "10.1.0.50", "Server", site="Lab")
pano = asset("pano1", "10.1.0.5", "Network", model="Panorama"); dm = asset("demo-fw", "10.77.0.1", demo=1); far = asset("far1", "10.1.0.14")
topo.put(fw, "config", {"ifaces": [{"name": "e1", "ip": "10.20.0.1", "prefix": 30}, {"name": "e2", "ip": "10.1.0.11", "prefix": 24}, {"name": "e3", "ip": "10.21.0.1", "prefix": 30}], "routes": []})
topo.put(rt, "config", {"ifaces": [{"name": "g1", "ip": "10.20.0.2", "prefix": 30}, {"name": "g2", "ip": "10.1.0.12", "prefix": 24}], "routes": [{"dst": "0.0.0.0/0", "gw": "10.1.0.13", "iface": "g2"}]})
topo.put(pf, "ssh", {"ifaces": [{"name": "vtnet0", "ip": "10.1.0.13", "prefix": 24}, {"name": "vtnet1", "ip": "10.21.0.2", "prefix": 30}], "routes": [{"dst": "0.0.0.0/0", "gw": "10.1.0.1", "iface": "vtnet0"}, {"dst": "10.20.0.0/24", "gw": "10.20.0.1", "iface": "vtnet1"}], "arp": [{"ip": "10.1.0.50", "mac": "aa:aa:aa:aa:aa:50", "port": "vtnet0"}]})
topo.put(pano, "config", {"ifaces": [{"name": "ethernet1/1", "ip": "10.20.0.1", "prefix": 30}], "routes": []})   # template leak must not create a phantom link
topo.put(dm, "config", {"ifaces": [{"name": "d1", "ip": "10.20.0.2", "prefix": 30}], "routes": []})
topo.put(far, "device-api", {"lldp": [{"local_port": "p1", "remote_name": "fw1", "remote_port": "e9"}], "ifaces": [], "routes": []})
sub = ex("INSERT INTO subnets(site,vlan_name,cidr,gateway,demo) VALUES('Lab','LAB-MGMT','10.1.0.0/24','10.1.0.1',0)")
ex("INSERT INTO subnets(site,vlan_name,cidr,gateway,demo) VALUES('Demo','DEMO','10.77.0.0/24','10.77.0.1',1)")
n = topo.rebuild(); L = [dict(x) for x in q("SELECT * FROM topo_links")]
def has(a, b, proto): return [l for l in L if l["proto"] == proto and {l["a_asset"], l["b_asset"]} == {a, b}]
assert len(has(fw, rt, "l3-subnet")) == 1 and has(fw, rt, "l3-subnet")[0]["a_port"] in ("e1", "g1"); ok("two assets on one /30 -> l3-subnet link with both interface names")
assert len(has(fw, pf, "l3-subnet")) == 1; ok("second /30 pair linked")
assert not [l for l in L if pano in (l["a_asset"], l["b_asset"]) and l["proto"] != "subnet"]; ok("Panorama template addresses create no phantom links (even if stored)")
assert not [l for l in L if dm in (l["a_asset"], l["b_asset"])]; ok("demo asset excluded from links")
assert len(has(rt, pf, "route")) == 1 and "via 10.1.0.13" in has(rt, pf, "route")[0]["info"]; ok("route next hop that is another asset's address -> route link")
assert not has(pf, fw, "route"); ok("route link not repeated where a direct /30 link already exists")
assert len(has(far, fw, "lldp")) == 1 and has(far, fw, "lldp")[0]["src"] == "Device API"; ok("LLDP neighbor from Device API source matched by asset name")
hubs = [l for l in L if l["proto"] == "subnet"]
assert {l["b_name"] for l in hubs} == {"10.1.0.0/24"} and {l["a_asset"] for l in hubs} == {fw, rt, pf, srv, pano, far}, [(l["a_asset"], l["b_name"]) for l in hubs]
assert all(l["b_kind"] == "subnet" and l["b_asset"] is None for l in hubs); ok("real IPAM subnet is a hub with every asset whose CMDB/interface address is inside; demo subnet and demo asset excluded")
assert not [l for l in L if l["proto"] == "arp"]; ok("ARP sighting between assets already on one LAN hub is not drawn twice")
by_src = {l["proto"]: l["src"] for l in L}
assert by_src["l3-subnet"] in ("Config backup", "SSH", "Config backup+SSH", "SSH+Config backup"); ok("link carries its source label")
g = topo.graph(); ids = {nn["id"] for nn in g["nodes"]}; hub = [nn for nn in g["nodes"] if nn["type"] == "subnet"]
assert len(hub) == 1 and hub[0]["name"] == "10.1.0.0/24" and hub[0]["ip"] == "LAB-MGMT" and "s:10.1.0.0/24" in ids and all(e["info"] is not None and "src" in e for e in g["edges"]); ok("graph(): hub node (name, VLAN label) and edge source/info")
assert {nn["id"] for nn in topo.graph("Lab")["nodes"]} >= {fw, rt}; ok("site filter still works with hubs")

# inferred LAN (no IPAM row) needs >= 2 owners; a single owner is not a LAN
a1 = asset("h1", "10.200.0.1"); a2 = asset("h2", "10.201.0.1")
topo.put(a1, "ssh", {"ifaces": [{"name": "x", "ip": "10.150.0.1", "prefix": 24}]}); topo.put(a2, "ssh", {"ifaces": [{"name": "y", "ip": "10.150.0.2", "prefix": 24}, {"name": "z", "ip": "10.151.0.2", "prefix": 24}]})
topo.rebuild(); L = [dict(x) for x in q("SELECT * FROM topo_links")]
inf = [l for l in L if l["proto"] == "subnet" and l["b_name"] == "10.150.0.0/24"]
assert {l["a_asset"] for l in inf} == {a1, a2} and "inferred" in inf[0]["info"] and not [l for l in L if l["b_name"] == "10.151.0.0/24"]; ok("shared subnet inferred from device interfaces becomes a hub; single-owner network does not")

# ARP-only evidence between assets NOT on a shared hub is drawn
b1 = asset("b1", "10.210.0.1"); b2 = asset("b2", "10.211.0.9", "Server")
topo.put(b1, "device-api", {"arp": [{"ip": "10.211.0.9", "mac": "aa:aa:aa:aa:aa:99", "port": "eth7"}]})
topo.rebuild(); L = [dict(x) for x in q("SELECT * FROM topo_links")]
assert len(has(b1, b2, "arp")) == 1 and has(b1, b2, "arp")[0]["a_port"] == "eth7"; ok("ARP link drawn when no stronger link or shared LAN exists")

# per-source storage: sources do not clobber each other
topo.put(fw, "device-api", {"lldp": [], "ifaces": [{"name": "e5", "ip": "10.1.0.11", "prefix": 24}], "routes": []})
rows = {r["source"] for r in q("SELECT source FROM topo_src WHERE asset_id=?", (fw,))}
assert rows == {"config", "device-api"}; topo.put(fw, "device-api", None, "boom")
r = q("SELECT * FROM topo_src WHERE asset_id=? AND source='device-api'", (fw,), one=True)
assert r["error"] == "boom" and json.loads(r["data"])["ifaces"][0]["name"] == "e5"; ok("topo_src keeps one row per (asset, source); a failed run keeps the last good data and records the error")
topo.put(fw, "device-api", {"ifaces": [{"name": "e5", "ip": "10.1.0.11", "prefix": 24}]}); assert q("SELECT error FROM topo_src WHERE asset_id=? AND source='device-api'", (fw,), one=True)["error"] is None
# legacy topo_raw rows migrate, then the table is emptied
ex("INSERT INTO topo_raw(asset_id,ts,source,data) VALUES(?,?,?,?)", (srv, "2026-01-01 00:00:00", "api", json.dumps({"lldp": []})))
topo.migrate(); r = q("SELECT source FROM topo_src WHERE asset_id=?", (srv,)); assert [x["source"] for x in r] == ["push"] and not q("SELECT * FROM topo_raw"); topo.migrate(); ok("legacy topo_raw rows migrate to topo_src (API push -> 'push'); migration is idempotent")

# existing sources still work: neighbor push shape, DCIM cable, SNMP-style MAC/ARP host mapping
sw = asset("sw9", "10.220.0.1", "Switch"); h9 = asset("h9", "10.220.0.9", "Server")
topo.store(sw, {"lldp": [], "cdp": [], "arp": [{"ip": "10.220.0.9", "mac": "AA:AA:AA:AA:AA:09"}], "mac": [{"mac": "aa:aa:aa:aa:aa:09", "port": "Gi1/0/5"}]}, "push")
L = [dict(x) for x in q("SELECT * FROM topo_links")]; assert len(has(sw, h9, "mac")) == 1 and has(sw, h9, "mac")[0]["a_port"] == "Gi1/0/5"; ok("neighbor-push ARP+MAC still maps a host to its access port")

# ---------------------------------------------------------------- IPsec
ip1 = asset("vpn-a", "10.230.0.1"); ip2 = asset("vpn-b", "10.230.0.2")
topo.put(ip2, "config", {"ifaces": [{"name": "wan", "ip": "198.51.100.2", "prefix": 30}], "routes": []})
topo.put(ip1, "config", {"ifaces": [{"name": "wan", "ip": "198.51.100.1", "prefix": 30}], "routes": []})
def tun(**k):
    d = {"org_id": None, "asset_id": None, "name": "t", "customer_name": "", "status": "Active", "vendor": "paloalto", "ike_version": "IKEv2", "local_ip": "", "peer_ip": "", "peer_id": "", "local_ts": "", "remote_ts": ""}; d.update(k)
    return ex("INSERT INTO ipsec_tunnels(org_id,asset_id,name,customer_name,status,vendor,ike_version,local_ip,peer_ip,peer_id,local_ts,remote_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", tuple(d[x] for x in ("org_id", "asset_id", "name", "customer_name", "status", "vendor", "ike_version", "local_ip", "peer_ip", "peer_id", "local_ts", "remote_ts")))
tun(asset_id=ip1, name="a-to-b", local_ip="198.51.100.1", peer_ip="198.51.100.2", local_ts="10.1.0.0/24", remote_ts="10.2.0.0/24")
tun(asset_id=ip2, name="b-to-a", local_ip="198.51.100.2", peer_ip="198.51.100.1")
tun(asset_id=ip1, name="to-partner", customer_name="Partner One", local_ip="198.51.100.1", peer_ip="203.0.113.77", status="Pending customer", local_ts="10.1.0.0/24", remote_ts="172.16.0.0/16")
tun(asset_id=ip1, name="draft", customer_name="Draft Co", peer_ip="203.0.113.99", status="Draft")
topo.rebuild(); L = [dict(x) for x in q("SELECT * FROM topo_links")]
assert len(has(ip1, ip2, "ipsec")) == 1 and "10.2.0.0/24" in has(ip1, ip2, "ipsec")[0]["info"]; ok("IPsec between two managed devices is one link (both tunnel rows describe the same pair)")
ext = [l for l in L if l["proto"] == "ipsec" and l["b_kind"] == "ipsec-peer"]
assert len(ext) == 1 and ext[0]["b_name"] == "Partner One" and ext[0]["b_asset"] is None and "external partner side" in ext[0]["info"] and "172.16.0.0/16" in ext[0]["info"]; ok("one-sided tunnel -> external partner node with the traffic selectors; Draft tunnels not drawn")
assert not [l for l in L if "psk" in json.dumps(l).lower() or "secret" in json.dumps(l).lower()]; ok("no pre-shared key material in links")
g = topo.graph(); assert [nn for nn in g["nodes"] if nn["type"] == "ipsec-peer" and nn["name"] == "Partner One" and nn["ip"] == "203.0.113.77"]; ok("graph(): ipsec-peer node carries the partner gateway address")

# ---------------------------------------------------------------- banner, eligibility, plan, template
s = {"snmp": {"eligible": 0, "ok": 0, "failed": 0, "why": "no asset has SNMPv3 credentials"}, "api": {"eligible": 4, "ok": 3, "failed": 1}, "ssh": {"eligible": 4, "ok": 4, "failed": 0},
     "config": {"parsed": 9}, "ipam": 2, "dcim": 0, "ipsec": 1, "links": 31}
b = P.format_banner(s)
assert b == "SNMPv3: 0 (no asset has SNMPv3 credentials) · Device API: 3 ok, 1 failed · SSH: 4 ok · Config backups: 9 parsed · IPAM subnets: 2 · DCIM cables: 0 · IPsec tunnels: 1 · Links: 31", b; ok("per-source banner says what ran and why a source was skipped")
e = topo.eligibility(); assert set(e) == {"snmp", "api", "ssh", "config", "ipam", "dcim", "ipsec", "push"} and e["ipam"] == 1 and e["snmp"] == 0 and e["ipsec"] == 3; ok("page header counts per source (demo subnets not counted)")
m, why, _ = topo.plan({"id": pano, "name": "pano1", "ip": "10.1.0.5", "model": "Panorama", "vendor": "Palo Alto Networks", "type": "Network", "org_id": None})
assert m is None; ok("plan(): no saved connection -> not eligible with a reason (%s)" % why)
cid = ex("INSERT INTO device_creds(asset_id,method,vendor,host,port,creds_enc,enabled) VALUES(?,?,?,?,?,?,1)", (fw, "api_write", "paloalto", "10.1.0.11", 443, "x"))
a = q("SELECT * FROM assets WHERE id=?", (fw,), one=True); assert topo.plan(a)[0] is None; ok("api_write credential alone never makes an asset eligible (read-only connections only)")
ex("UPDATE assets SET vendor='Palo Alto Networks' WHERE id=?", (fw,))
from app import cloud
ex("INSERT INTO device_creds(asset_id,method,vendor,host,port,creds_enc,enabled) VALUES(?,?,?,?,?,?,1)", (fw, "api", "paloalto", "10.99.99.99", 443, cloud.enc({"api_key": "k"}) if hasattr(cloud, "enc") else "x"))
a = q("SELECT * FROM assets WHERE id=?", (fw,), one=True); r = topo.plan(a); assert r[0] is None and "CMDB" in r[1] or "not authorized" in r[1], r; ok("connection host different from the CMDB IP is refused")
html = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app/templates/topology.html")).read()
for bad in ("#fafbfc", "#ccc", "'#fff'", "'#666'", "#fff\""): assert bad not in html, bad
for v in ("var(--card)", "var(--line)", "var(--ink)", "var(--muted)"): assert v in html, v
assert "e-l3-subnet" in html and "e-route" in html and "e-subnet" in html and "e-cable" in html and "e-ipsec" in html and "e-lldp" in html and "e-cdp" in html and "e-arp" in html; ok("template: no hard-coded light colors; theme variables; one style per link type; legend")
# the page is well-formed: every <script> closes with a plain <\/script> (never an escaped <\/script>)
CL = "<" + "/script>"; assert "<\\/" not in html and html.count("<script") == html.count(CL), "unbalanced script tags"; ok("template: script tags balanced")
# interactive-session fallback (devices that drop exec channels): output split by the echoed command lines
from app import scanner
_cmds = ("show lldp neighbors", "show ip arp")
scanner._ssh_shell = lambda h, p, u, pw, c, **k: "r1#terminal length 0\r\nr1#show lldp neighbors\r\nTotal entries displayed: 0\r\nr1#show ip arp\r\nInternet  10.0.0.2  5  aabb.cc00.0100  ARPA  Gi1\r\nr1#"
_o, _n = topo._ssh_interactive({"host": "x", "port": 22, "cr": {"username": "u", "password": "p"}}, _cmds)
assert "Total entries" in _o[_cmds[0]] and "10.0.0.2" in _o[_cmds[1]] and "10.0.0.2" not in _o[_cmds[0]] and not _n, (_o, _n); ok("ssh interactive fallback splits output per command")
assert topo._usrc("SSH+Config backup", "Device API+Config backup") == "Device API+SSH+Config backup" and topo._usrc("CMDB", "") == "CMDB"; ok("link source labels: each source once, fixed order")
# ================================================================ 0.29.1: per-source toggles, view filters, layout, exports
from app.p4 import topoexport as X
import csv, io, zipfile, urllib.parse
from xml.dom import minidom
U = {"id": 0, "username": "tester", "is_platform_admin": 1, "is_admin": 1, "group_list": ["Admin", "Network"], "groups": "Admin"}
def asset(name, ip, typ="Router"): return ex("INSERT INTO assets(name,type,ip,site) VALUES(?,?,?,?)", (name, typ, ip, "T1"))
a1, a2, a3, a4 = asset("tg-a1", "10.77.0.1"), asset("tg-a2", "10.77.0.2"), asset("tg-a3", "10.77.1.1"), asset("tg-a4", "10.77.1.2")
topo.put(a1, "config", {"ifaces": [{"name": "e1", "ip": "10.77.0.1", "prefix": 30}], "routes": []}); topo.put(a2, "config", {"ifaces": [{"name": "e1", "ip": "10.77.0.2", "prefix": 30}], "routes": []})
topo.put(a3, "ssh", {"ifaces": [{"name": "e2", "ip": "10.77.1.1", "prefix": 30}], "routes": [], "arp": []}); topo.put(a4, "ssh", {"ifaces": [{"name": "e2", "ip": "10.77.1.2", "prefix": 30}], "routes": [], "arp": []})
def l3(x, y): return [l for l in q("SELECT * FROM topo_links WHERE proto='l3-subnet'") if {l["a_asset"], l["b_asset"]} == {x, y}]
topo.rebuild(set(topo.SOURCES)); assert l3(a1, a2) and l3(a3, a4); ok("both /30 pairs are drawn with every source on")
topo.rebuild(set(topo.SOURCES) - {"config"}); assert not l3(a1, a2) and l3(a3, a4); ok("Config backups off: config-derived links are not drawn, SSH ones stay")
topo.rebuild(set(topo.SOURCES) - {"ssh"}); assert l3(a1, a2) and not l3(a3, a4); ok("SSH off: SSH-derived links are not drawn, config ones stay")
n_all = topo.rebuild(set(topo.SOURCES)); n_noipam = topo.rebuild(set(topo.SOURCES) - {"ipam", "dcim", "ipsec"}); assert n_noipam <= n_all; assert not [l for l in q("SELECT * FROM topo_links WHERE info LIKE '%IPAM%'")]; ok("IPAM / DCIM / IPsec off: none of their links or hubs remain")
topo.rebuild(set(topo.SOURCES))
# collect_all honours the toggles and never touches a source that is off
calls = []
_o = (topo.collect, topo.collect_device, topo.collect_config)
topo.collect = lambda a: calls.append("snmp") or (None, None); topo.collect_device = lambda a, pl: calls.append("device") or ("ssh", {}, None); topo.collect_config = lambda a: calls.append("config") or "parsed"
s = topo.collect_all(enabled=["ipam"]); b = P.format_banner(s)
assert not calls and b.startswith("SNMPv3: off · Device API: off · SSH: off · Config backups: off · IPAM subnets: ") and "DCIM cables: off" in b and "IPsec tunnels: off" in b, (calls, b); ok("only IPAM on: no SNMP / device / config work runs; banner says off")
s = topo.collect_all(enabled=["config"]); assert set(calls) == {"config"} and "Config backups: " in P.format_banner(s) and "off" in P.format_banner(s) and s["off"] == ["snmp", "api", "ssh", "ipam", "dcim", "ipsec"], (calls, s["off"]); ok("only Config backups on: just the config parser runs")
calls.clear(); s = topo.collect_all(enabled=["ssh", "config"]); assert "snmp" not in calls and "Device API: off" in P.format_banner(s) and "SSH: " in P.format_banner(s) and "SSH: off" not in P.format_banner(s); ok("SSH + Config on: Device API and SNMPv3 are skipped cleanly")
topo.collect, topo.collect_device, topo.collect_config = _o
topo.setset("topo_sources", ""); assert topo.enabled_sources() == set(topo.SOURCES); ok("default: every source on until someone changes it")
r = topo.topo_collect(U, asset_id="", src_form="1", src=[])
assert "at least one" in urllib.parse.unquote_plus(r.headers["location"]) and topo.enabled_sources() == set(topo.SOURCES); ok("unticking every source is refused and nothing is saved")
topo.collect, topo.collect_device, topo.collect_config = (lambda a: (None, None)), (lambda a, pl: ("ssh", {}, None)), (lambda a: "skipped:none")
r = topo.topo_collect(U, asset_id="", src_form="1", src=["ssh", "ipam", "bogus"])
assert topo.enabled_sources() == {"ssh", "ipam"} and "Config backups: off" in urllib.parse.unquote_plus(r.headers["location"]), r.headers["location"]; ok("Collect now with the Collection-sources panel saves the choice and uses it")
r = topo.topo_collect(U, asset_id="", src_form="", src=[]); assert "Device API: off" in urllib.parse.unquote_plus(r.headers["location"]); ok("a per-asset re-collect (no panel) uses the saved choice")
r = topo.topo_sources(U, src=["config", "ipam", "dcim"]); assert topo.enabled_sources() == {"config", "ipam", "dcim"} and "Sources saved (3 of 7 on)" in urllib.parse.unquote_plus(r.headers["location"]); ok("Save only stores the sources and rebuilds the map")
topo.collect, topo.collect_device, topo.collect_config = _o
topo.setset("topo_sources", ""); topo.setset("topo_enabled", "0"); topo.rebuild()

# view filters (same rules as the page)
G = {"nodes": [{"id": 1, "name": "fw1", "type": "Firewall", "site": "", "ip": "10.0.0.1"}, {"id": 2, "name": "rtr1", "type": "Router", "site": "", "ip": "10.0.0.2"}, {"id": 3, "name": "sw1", "type": "Switch", "site": "", "ip": "10.0.0.3"},
     {"id": 4, "name": "lb1", "type": "Load Balancer", "site": "", "ip": "10.0.0.4"}, {"id": 5, "name": "srv1", "type": "Server", "site": "", "ip": "10.0.0.5"}, {"id": 6, "name": "srv2", "type": "Cloud VM", "site": "", "ip": "10.0.0.6"},
     {"id": "s:10.0.0.0/24", "name": "10.0.0.0/24", "type": "subnet", "site": "", "ip": ""}, {"id": "p:Acme", "name": "Acme", "type": "ipsec-peer", "site": "", "ip": "203.0.113.1"}, {"id": "x:gw", "name": "gw", "type": "unmanaged", "site": "", "ip": ""}],
     "edges": [{"s": 1, "t": 2, "proto": "l3-subnet"}, {"s": 2, "t": 3, "proto": "lldp"}, {"s": 3, "t": 4, "proto": "cdp"}, {"s": 5, "t": "s:10.0.0.0/24", "proto": "subnet"}, {"s": 6, "t": "s:10.0.0.0/24", "proto": "subnet"},
     {"s": 2, "t": "s:10.0.0.0/24", "proto": "subnet"}, {"s": 1, "t": "p:Acme", "proto": "ipsec"}, {"s": 2, "t": "x:gw", "proto": "route"}, {"s": 5, "t": 3, "proto": "arp"}]}
assert {X.node_kind(n) for n in G["nodes"] if n["id"] in (1,)} == {"fw"} and [X.node_kind(n) for n in G["nodes"]] == ["fw", "net", "net", "net", "host", "host", "subnet", "peer", "host"]; ok("node roles: firewall / network (router, switch, load balancer) / host / subnet / partner")
assert [t[1] for t in X.LINK_TYPES] == sorted((t[1] for t in X.LINK_TYPES), key=str.lower) and len(X.LINK_TYPES) == 9; ok("link types: nine, alphabetical")
v = X.view(G); assert len(v["nodes"]) == 9 and len(v["edges"]) == 9; ok("view: everything on")
v = X.view(G, hosts=False, hubs=False, iso=True); assert {n["name"] for n in v["nodes"]} == {"fw1", "rtr1", "sw1", "lb1", "Acme"} and {e["proto"] for e in v["edges"]} == {"l3-subnet", "lldp", "cdp", "ipsec"}; ok("Network core only: hosts, hubs and isolated nodes are dropped")
v = X.view(G, links=["subnet"], hosts=True, hubs=True, iso=True); assert {n["name"] for n in v["nodes"]} == {"srv1", "srv2", "rtr1", "10.0.0.0/24"} and len(v["edges"]) == 3; ok("only LAN-subnet links on, hide isolated: just the subnet cluster stays")
v = X.view(G, links=[], iso=True); assert not v["nodes"] and not v["edges"]; v = X.view(G, links=[], iso=False); assert len(v["nodes"]) == 9 and not v["edges"]; ok("all link types off: no edges; hide-isolated then empties the map")
v = X.view(G, links=["mac", "arp"]); assert [e["proto"] for e in v["edges"]] == ["arp"]; ok("ARP / MAC toggle covers both protocols")
# tiered layout: rows in role order, no label overlap
big = {"nodes": list(G["nodes"]) + [{"id": 100 + i, "name": "host-with-a-long-name-%02d" % i, "type": "Server", "site": "", "ip": ""} for i in range(40)], "edges": list(G["edges"]) + [{"s": 100 + i, "t": "s:10.0.0.0/24", "proto": "subnet"} for i in range(40)]}
pos = X.tier_layout(big["nodes"], big["edges"]); ys = {}
for n in big["nodes"]: ys.setdefault(X.TIER[X.node_kind(n)], set()).add(round(pos[n["id"]][1]))
assert max(ys[0]) < min(ys[1]) < min(ys[2]) and max(ys[1]) < min(ys[2]) and max(ys[2]) < min(ys[3]) and len(ys[3]) >= 3, ys; ok("tiered layout: firewalls/partners above routers/switches/LBs above subnet hubs above servers; a long host row wraps into several lines")
bad = []
for i, a in enumerate(big["nodes"]):
    for b in big["nodes"][i + 1:]:
        (x1, y1), (x2, y2) = pos[a["id"]], pos[b["id"]]
        if abs(y1 - y2) < 40 and abs(x1 - x2) < (X.slot_w(a) + X.slot_w(b)) / 2 - 1: bad.append((a["name"], b["name"]))
assert not bad, bad[:3]; ok("tiered layout: no two labels in a row overlap (slot widths follow the label length)")

# Visio export
vg = X.view(G); data = X.vsdx_bytes(vg); z = zipfile.ZipFile(io.BytesIO(data)); names = set(z.namelist())
assert {"[Content_Types].xml", "_rels/.rels", "visio/document.xml", "visio/pages/pages.xml", "visio/pages/page1.xml", "visio/_rels/document.xml.rels", "visio/pages/_rels/pages.xml.rels"} <= names, names
for nme in names: minidom.parseString(z.read(nme))
ct = z.read("[Content_Types].xml").decode(); assert "application/vnd.ms-visio.drawing.main+xml" in ct and "application/vnd.ms-visio.page+xml" in ct and "application/vnd.ms-visio.pages+xml" in ct
page = minidom.parseString(z.read("visio/pages/page1.xml")); shapes = page.getElementsByTagName("Shape"); conns = page.getElementsByTagName("Connect")
assert len(shapes) == len(vg["nodes"]) + len(vg["edges"]) and len(conns) == 2 * len(vg["edges"]), (len(shapes), len(conns))
txt = z.read("visio/pages/page1.xml").decode(); assert all(n["name"] in txt for n in vg["nodes"]) and 'N="ObjType" V="2"' in txt and "Ellipse" in txt; ok(".vsdx: valid zip with the Visio parts, a shape per device, a glued connector per link, readable labels")
ids = {s.getAttribute("ID") for s in shapes}; assert all(c.getAttribute("FromSheet") in ids and c.getAttribute("ToSheet") in ids for c in conns); ok(".vsdx: every connector end is glued to an existing shape")
styles = {re.search(r'N="LineColor" V="(#[0-9a-f]{6})"', s.toxml()).group(1) for s in shapes if s.getAttribute("NameU") and re.search(r'N="FillForegnd"', s.toxml())}; assert len(styles) >= 5, styles; ok(".vsdx: firewalls, routers, switches, load balancers, hubs, hosts and partners have distinct styling (%d colours)" % len(styles))
d2 = X.vsdx_bytes(vg, {"1": [500, 300]}); assert b'PinX" V="' in zipfile.ZipFile(io.BytesIO(d2)).read("visio/pages/page1.xml"); assert X.vsdx_bytes({"nodes": [], "edges": []}); ok(".vsdx: browser positions are honoured; an empty map still produces a valid file")
rv = topo.topo_vsdx(site="", links=None, hosts=1, hubs=1, iso=0, layout="tiered", pos="", u=U); assert rv.media_type == "application/vnd.ms-visio.drawing" and "attachment" in rv.headers["content-disposition"] and ".vsdx" in rv.headers["content-disposition"] and zipfile.is_zipfile(io.BytesIO(rv.body)); ok("GET /topology/export.vsdx returns an attachment that is a zip")
n_all = len(minidom.parseString(zipfile.ZipFile(io.BytesIO(topo.topo_vsdx(site="", links=None, hosts=1, hubs=1, iso=0, layout="tiered", pos="", u=U).body)).read("visio/pages/page1.xml")).getElementsByTagName("Connect"))
n_none = len(minidom.parseString(zipfile.ZipFile(io.BytesIO(topo.topo_vsdx(site="", links="", hosts=1, hubs=1, iso=0, layout="tiered", pos="not json", u=U).body)).read("visio/pages/page1.xml")).getElementsByTagName("Connect")); assert n_all > 0 and n_none == 0; ok("export follows the filter parameters (all link types off = no connectors); bad positions are ignored")
# Lucidchart CSV
cs = X.lucid_csv(vg); rows = list(csv.reader(io.StringIO(cs))); assert rows[0] == ["Id", "Name", "Shape Library", "Page ID", "Contained By", "Group", "Line Source", "Line Destination", "Source Arrow", "Destination Arrow", "Status", "Text Area 1"]; ok("Lucidchart CSV: the standard column header")
assert rows[1][1] == "Page" and rows[1][0] == "1"; shp = [r for r in rows[2:] if r[1] != "Line"]; lns = [r for r in rows[2:] if r[1] == "Line"]
assert len(shp) == len(vg["nodes"]) and len(lns) == len(vg["edges"]) and all(r[3] == "1" and r[2] for r in shp) and len({r[0] for r in rows}) == len(rows); ok("Lucidchart CSV: a Page row, one shape per device, one Line per link, unique Ids")
sid = {r[0] for r in shp}; assert all(r[6] in sid and r[7] in sid and r[8] == "None" for r in lns) and any("fw1" in r[11] for r in shp); assert any(r[11].startswith("LLDP") for r in lns); ok("Lucidchart CSV: Line Source / Destination point at shape Ids; labels carry names and link types")
rl = topo.topo_lucid(site="", links="l3-subnet", hosts=0, hubs=0, iso=1, u=U); lr = list(csv.reader(io.StringIO(rl.body.decode()))); r0 = topo.topo_lucid(site="", links="", hosts=1, hubs=1, iso=0, u=U); l0 = list(csv.reader(io.StringIO(r0.body.decode())))
assert rl.media_type.startswith("text/csv") and "attachment" in rl.headers["content-disposition"] and [r for r in lr if r[1] == "Line"] and not [r for r in l0 if r[1] == "Line"] and len(l0) > 2; ok("GET /topology/export/lucid.csv follows the filters")
paths = {r.path for r in topo.router.routes}; assert {"/topology/export.vsdx", "/topology/export/lucid.csv", "/topology/sources"} <= paths; ok("export and sources routes are registered")
# page controls
for needed in ("Tiered (Clean)", "Force (Spread)", "Fit to view", "Re-layout", "Reset layout", "Network core only", "Show servers / hosts", "Show subnet hubs", "Hide isolated nodes", "Collection sources", "Collect now",
               'data-x="jpeg"', 'data-x="lucid"', 'data-x="png"', 'data-x="svg"', 'data-x="vsdx"', "/topology/export.vsdx", "/topology/export/lucid.csv", "/topology.json", "localStorage", "topo-prefs-v1", "toBlob", "Title and legend", "name=\"src\""):
    assert needed in html, needed
exp = re.findall(r'data-x="(\w+)">([^<]+)</a>|<a href="/topology.json[^"]*">(JSON)</a>', html); labels = [(a[1] or a[2]) for a in exp]; assert labels == ["JPEG", "JSON", "Lucidchart CSV", "PNG", "SVG", "Visio (.vsdx)"], labels; ok("page: layout, filter, fit/reset, sources and export controls present; Export menu alphabetical (JPEG, JSON, Lucidchart CSV, PNG, SVG, Visio)")
assert "'#000'" not in html and "'#fff'" not in html and "background:#" not in re.split(r"<style[^>]*>", html)[1].split("</style>")[0]; ok("page: still no hard-coded light colours")
# collection never starts on its own
started = []; topo.collect_all = lambda *a, **k: started.append(1); topo.tick(); import time; time.sleep(0.2); assert not started; ok("tick() does nothing unless topo_enabled is on")
print("ALL TOPO MULTISOURCE PASS")

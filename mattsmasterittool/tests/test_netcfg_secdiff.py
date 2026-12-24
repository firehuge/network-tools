"""Fixture tests for Security-Aware Network Config Drift Diff across all 8 network platforms."""
from __future__ import annotations

from app.p4.netcfg_secdiff import analyze_config_drift, detect_vendor


def test_clean_identical_config_has_zero_findings():
    cfg = "hostname edge-fw-01\nlogging host 198.51.100.10\n"
    res = analyze_config_drift(cfg, cfg, vendor="iosxe")
    assert res["risk_level"] == "none"
    assert res["total_findings"] == 0
    assert res["findings"] == []


def test_panos_any_any_and_log_disable_and_ike_drift():
    old = """<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">
<rulebase><security><rules><entry name="allow-web"><source><member>192.0.2.0/24</member></source>
<destination><member>198.51.100.10</member></destination><action>allow</action><log-end>yes</log-end></entry></rules></security></rulebase>
</entry></vsys></entry></devices></config>"""
    new = old + """
<entry name="temp-any"><source><member>any</member></source><destination><member>any</member></destination><action>allow</action><log-end>no</log-end></entry>
<ike><gateway><entry name="gw-dr"><authentication><certificate><local-certificate><name>mmit-ike-2026</name></local-certificate></certificate></authentication></entry></gateway></ike>
"""
    res = analyze_config_drift(old, new)
    assert res["vendor"] == "panos"
    assert res["risk_level"] == "critical"
    cats = {f["category"] for f in res["findings"]}
    assert {"any-any-exposure", "logging-disabled", "ipsec-vpn-change"} <= cats


def test_fortigate_any_any_weak_crypto_and_mgmt_exposure():
    old = """config firewall policy
    edit 1
        set srcaddr "corp-net"
        set dstaddr "app-srv"
        set action accept
        set logtraffic all
    next
end"""
    new = old + """
config firewall policy
    edit 99
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set logtraffic disable
    next
end
config system interface
    edit "port1"
        set allowaccess ping https http telnet
    next
end
config vpn ipsec phase1-interface
    edit "tun-dr"
        set remote-gw 203.0.113.50
        set proposal 3des-md5
    next
end"""
    res = analyze_config_drift(old, new)
    assert res["vendor"] == "fortigate"
    assert res["risk_level"] == "critical"
    cats = {f["category"] for f in res["findings"]}
    assert {"any-any-exposure", "logging-disabled", "weak-crypto", "mgmt-exposure", "ipsec-vpn-change"} <= cats


def test_pfsense_any_any_and_removed_logging_and_ipsec():
    old = """<pfsense><filter><rule><type>pass</type><source><address>192.0.2.0/24</address></source><destination><address>198.51.100.5</address></destination><log/></rule></filter></pfsense>"""
    new = """<pfsense><filter><rule><type>pass</type><source><any/></source><destination><any/></destination></rule></filter><ipsec><phase1><certref>abc123</certref></phase1></ipsec></pfsense>"""
    res = analyze_config_drift(old, new)
    assert res["vendor"] == "pfsense"
    assert res["risk_level"] == "critical"
    cats = {f["category"] for f in res["findings"]}
    assert {"any-any-exposure", "logging-disabled", "ipsec-vpn-change"} <= cats


def test_iosxe_acl_any_any_telnet_bgp_and_ikev2():
    old = """hostname c8kv-edge
logging host 198.51.100.20
line vty 0 4
 access-class MGMT-ACL in
 transport input ssh
"""
    new = """hostname c8kv-edge
no logging host 198.51.100.20
ip access-list extended OUTSIDE-IN
 permit ip any any
ip http server
line vty 0 4
 transport input ssh telnet
router bgp 65001
 neighbor 203.0.113.10 remote-as 65002
crypto ikev2 profile BRANCH-IKEV2
 pki trustpoint mmit-2026
"""
    res = analyze_config_drift(old, new)
    assert res["vendor"] == "iosxe"
    assert res["risk_level"] == "critical"
    cats = {f["category"] for f in res["findings"]}
    assert {"any-any-exposure", "logging-disabled", "mgmt-exposure", "bgp-routing-change", "ipsec-vpn-change"} <= cats


def test_junos_telnet_weak_crypto_bgp_and_ipsec():
    old = "set system syslog host 198.51.100.30 any notice\n"
    new = """set system services telnet
set security ike proposal weak-prop encryption-algorithm 3des-cbc
set protocols bgp group WAN neighbor 203.0.113.20 peer-as 65100
"""
    res = analyze_config_drift(old, new)
    assert res["vendor"] == "junos"
    assert res["risk_level"] == "high"
    cats = {f["category"] for f in res["findings"]}
    assert {"logging-disabled", "mgmt-exposure", "weak-crypto", "ipsec-vpn-change", "bgp-routing-change"} <= cats


def test_f5_wide_open_virtual_and_removed_syslog():
    old = "sys syslog { remote-servers { log1 { host 198.51.100.40 } } }\n"
    new = """ltm virtual /Common/vs-open {
    destination 0.0.0.0:0
    ip-protocol any
}
net ipsec ike-peer /Common/peer-dr {
    remote-address 203.0.113.40
}
"""
    res = analyze_config_drift(old, new)
    assert res["vendor"] == "f5"
    assert res["risk_level"] == "critical"
    cats = {f["category"] for f in res["findings"]}
    assert {"any-any-exposure", "logging-disabled", "ipsec-vpn-change"} <= cats


def test_vyos_any_any_telnet_ipsec_and_bgp():
    old = "set service ssh port 22\n"
    new = """set service telnet port 23
set firewall ipv4 forward filter rule 10 action accept source address 0.0.0.0/0
set vpn ipsec site-to-site peer dr-site remote-address 203.0.113.60
set protocols bgp neighbor 203.0.113.61 remote-as 65200
"""
    res = analyze_config_drift(old, new)
    assert res["vendor"] == "vyos"
    assert res["risk_level"] == "critical"
    cats = {f["category"] for f in res["findings"]}
    assert {"any-any-exposure", "mgmt-exposure", "ipsec-vpn-change", "bgp-routing-change"} <= cats


def test_mikrotik_any_any_telnet_ipsec_and_bgp():
    old = "/ip service set telnet disabled=yes\n"
    new = """/ip service set telnet disabled=no
/ip firewall filter add action=accept chain=forward comment="temp allow all"
/ip ipsec peer add name=dr-peer address=203.0.113.70/32
/routing bgp connection add name=wan-bgp remote.as=65300
"""
    res = analyze_config_drift(old, new)
    assert res["vendor"] == "mikrotik"
    assert res["risk_level"] == "critical"
    cats = {f["category"] for f in res["findings"]}
    assert {"any-any-exposure", "mgmt-exposure", "ipsec-vpn-change", "bgp-routing-change"} <= cats

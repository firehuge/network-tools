"""Unit tests for per-block Cisco IOS-XE and F5 BIG-IP TMOS STIG parsing.

Proves that whole-config regex false passes are eliminated: one compliant line
or stanza can never mask a non-compliant line, virtual server, or SSL profile
elsewhere in the configuration.
"""
from __future__ import annotations

from app.compliance.evaluate import evaluate_vendor_config
from app.compliance.block_parser import parse_ios_line_blocks, parse_tmsh_blocks


def _ev(vendor: str, cfg: str, **kw) -> dict:
    return {r.id: r for r in evaluate_vendor_config(vendor, cfg, **kw)}


def _ios(body: str) -> str:
    return f"hostname R-TEST\n!\n{body.strip()}\n!\nend\n"


# ---------------------------------------------------------------------------
# Cisco IOS-XE per-block line tests (line con / line vty)
# ---------------------------------------------------------------------------

def test_ios_exec_timeout_mixed_good_and_bad_blocks_fails():
    """A compliant line con 0 / line vty 0 4 must NOT mask a bad or missing exec-timeout on line vty 5 15."""
    all_good = _ios("""
aaa new-model
line con 0
 exec-timeout 5 0
 login local
line vty 0 4
 exec-timeout 5 0
 transport input ssh
 login local
line vty 5 15
 exec-timeout 4 30
 transport input ssh
 login local
""")
    assert _ev("cisco", all_good)["IOS-04"].result == "MATCH"

    # Mixed: con 0 and vty 0 4 are good, vty 5 15 has 10-minute timeout
    mixed_over = _ios("""
aaa new-model
line con 0
 exec-timeout 5 0
line vty 0 4
 exec-timeout 5 0
 transport input ssh
line vty 5 15
 exec-timeout 10 0
 transport input ssh
""")
    r_over = _ev("cisco", mixed_over)["IOS-04"]
    assert r_over.result == "MISMATCH"
    assert any("line vty 5 15" in ln for ln in r_over.lines)

    # Mixed: con 0 is good, vty 0 4 omits exec-timeout (defaults to 10 min)
    mixed_missing = _ios("""
aaa new-model
line con 0
 exec-timeout 5 0
line vty 0 4
 transport input ssh
""")
    r_miss = _ev("cisco", mixed_missing)["IOS-04"]
    assert r_miss.result == "MISMATCH"
    assert any("line vty 0 4" in ln and "missing" in ln for ln in r_miss.lines)

    # Mixed: con 0 is good, vty 5 15 has exec-timeout 0 0 (never)
    mixed_never = _ios("""
aaa new-model
line con 0
 exec-timeout 5 0
line vty 0 4
 exec-timeout 5 0
 transport input ssh
line vty 5 15
 exec-timeout 0 0
 transport input ssh
""")
    r_never = _ev("cisco", mixed_never)["IOS-04"]
    assert r_never.result == "MISMATCH"
    assert any("line vty 5 15" in ln for ln in r_never.lines)

    # Disabled extra VTY (transport input none + no exec) is allowed without exec-timeout
    disabled_vty = _ios("""
aaa new-model
line con 0
 exec-timeout 5 0
line vty 0 4
 exec-timeout 5 0
 transport input ssh
line vty 5 15
 no exec
 transport input none
""")
    assert _ev("cisco", disabled_vty)["IOS-04"].result == "MATCH"


def test_ios_transport_input_mixed_good_and_bad_vty_fails():
    """One `transport input ssh` VTY block must NOT mask telnet, all, or omitted transport input on another."""
    all_ssh = _ios("""
line vty 0 4
 transport input ssh
line vty 5 15
 transport input none
""")
    assert _ev("cisco", all_ssh)["IOS-01"].result == "MATCH"

    mixed_telnet = _ios("""
line vty 0 4
 transport input ssh
line vty 5 15
 transport input telnet ssh
""")
    r_tel = _ev("cisco", mixed_telnet)["IOS-01"]
    assert r_tel.result == "MISMATCH"
    assert any("line vty 5 15" in ln for ln in r_tel.lines)

    mixed_missing = _ios("""
line vty 0 4
 transport input ssh
line vty 5 15
 exec-timeout 5 0
""")
    r_miss = _ev("cisco", mixed_missing)["IOS-01"]
    assert r_miss.result == "MISMATCH"
    assert any("line vty 5 15" in ln and "missing" in ln for ln in r_miss.lines)


def test_ios_line_login_auth_mixed_blocks_fails():
    """IOS-12 flags `no login` or missing login on any con/vty block even when another block is authenticated."""
    all_auth = _ios("""
line con 0
 exec-timeout 5 0
 login local
line vty 0 4
 exec-timeout 5 0
 transport input ssh
 login local
""")
    assert _ev("cisco", all_auth)["IOS-12"].result == "MATCH"

    mixed_no_login = _ios("""
aaa new-model
line con 0
 exec-timeout 5 0
 login authentication default
line vty 0 4
 exec-timeout 5 0
 transport input ssh
 no login
""")
    r_nl = _ev("cisco", mixed_no_login)["IOS-12"]
    assert r_nl.result == "MISMATCH"
    assert any("line vty 0 4" in ln and "no login" in ln for ln in r_nl.lines)

    mixed_unauth_no_aaa = _ios("""
no aaa new-model
line con 0
 login local
line vty 0 4
 transport input ssh
""")
    r_ua = _ev("cisco", mixed_unauth_no_aaa)["IOS-12"]
    assert r_ua.result == "MISMATCH"
    assert any("line vty 0 4" in ln for ln in r_ua.lines)


def test_ios_http_timeout_policy_checked_when_http_enabled():
    """When ip http secure-server is enabled, an excessive ip http timeout-policy idle fails IOS-04."""
    cfg_bad = _ios("""
ip http secure-server
ip http timeout-policy idle 600 life 86400 requests 100
line con 0
 exec-timeout 5 0
line vty 0 4
 exec-timeout 5 0
 transport input ssh
""")
    r = _ev("cisco", cfg_bad)["IOS-04"]
    assert r.result == "MISMATCH"
    assert any("timeout-policy" in ln for ln in r.lines)


# ---------------------------------------------------------------------------
# F5 BIG-IP TMOS brace-aware per-block tests (management + LTM profiles/virtuals)
# ---------------------------------------------------------------------------

_F5_BASE = """# MMIT_SOURCE mode=full_cli
sys global-settings {
    gui-security-banner enabled
    gui-security-banner-text "Authorized use only"
}
sys httpd {
    allow { 192.0.2.0/24 }
    auth-pam-idle-timeout 600
    ssl-protocol "all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1"
}
sys sshd {
    allow { 192.0.2.0/24 }
    banner enabled
    banner-text "Authorized use only"
    inactivity-timeout 600
}
auth password-policy {
    max-login-failures 3
    minimum-length 15
    policy-enforcement enabled
}
sys ntp {
    servers { 192.0.2.123 198.51.100.123 }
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


def test_f5_tmsh_parser_does_not_cross_stanza_boundaries():
    """A compliant field in one stanza cannot satisfy a missing/bad field in another stanza."""
    blocks = parse_tmsh_blocks(_F5_BASE)
    assert len(blocks) == 7

    # Duplicate sys httpd block: first is good, second weakens idle timeout & TLS
    dup_bad = _F5_BASE + """
sys httpd {
    allow { All }
    auth-pam-idle-timeout 1800
    ssl-protocol "all -SSLv2 -SSLv3"
}
"""
    res = _ev("f5", dup_bad)
    assert res["F5-03"].result == "MISMATCH"
    assert res["F5-11"].result == "MISMATCH"
    assert res["F5-13"].result == "MISMATCH"


def test_f5_per_profile_ssl_mixed_good_and_bad_fails():
    """One hardened client-ssl profile must NOT mask a legacy TLSv1.0/weak-cipher profile."""
    all_good = _F5_BASE + """
ltm profile client-ssl /Common/tls12_strict {
    ciphers ECDHE+AES-GCM:!SSLv3:!TLSv1:!TLSv1.1:!RC4:!3DES
    options { dont-insert-empty-fragments no-sslv3 no-tlsv1 no-tlsv1.1 }
}
ltm profile server-ssl /Common/srv_tls12 {
    ciphers ECDHE+AES-GCM:!SSLv3:!TLSv1:!TLSv1.1
    options { no-sslv3 no-tlsv1 no-tlsv1.1 }
}
"""
    assert _ev("f5", all_good)["F5-14"].result == "MATCH"

    mixed_bad = all_good + """
ltm profile client-ssl /Common/legacy_app_ssl {
    ciphers DEFAULT:RC4
    options { dont-insert-empty-fragments }
}
"""
    r = _ev("f5", mixed_bad)["F5-14"]
    assert r.result == "MISMATCH"
    assert any("/Common/legacy_app_ssl" in ln for ln in r.lines)


def test_f5_per_virtual_mixed_good_and_bad_fails():
    """One compliant HTTPS virtual server must NOT mask a virtual using a weak SSL profile or unredirected HTTP."""
    # All compliant: HTTPS virtual with strict SSL + HTTP virtual with HTTPS redirect iRule
    all_good = _F5_BASE + """
ltm profile client-ssl /Common/tls12_strict {
    ciphers ECDHE+AES-GCM:!SSLv3:!TLSv1:!TLSv1.1
    options { no-sslv3 no-tlsv1 no-tlsv1.1 }
}
ltm virtual /Common/vs_app_https {
    destination /Common/192.0.2.10:443
    profiles {
        /Common/http { }
        /Common/tls12_strict { context clientside }
    }
}
ltm virtual /Common/vs_app_http_redir {
    destination /Common/192.0.2.10:80
    rules {
        /Common/_sys_https_redirect
    }
}
"""
    res_good = _ev("f5", all_good)
    assert res_good["F5-14"].result == "MATCH"
    assert res_good["F5-15"].result == "MATCH"

    # Mixed: good HTTPS virtual + bad virtual referencing legacy SSL profile + bad cleartext HTTP virtual
    mixed_bad = all_good + """
ltm profile client-ssl /Common/legacy_ssl {
    ciphers DEFAULT
    options { dont-insert-empty-fragments }
}
ltm virtual /Common/vs_legacy_https {
    destination /Common/192.0.2.11:443
    profiles {
        /Common/legacy_ssl { context clientside }
    }
}
ltm virtual /Common/vs_plain_http {
    destination /Common/192.0.2.12:80
    profiles {
        /Common/http { }
    }
}
"""
    res_bad = _ev("f5", mixed_bad)
    assert res_bad["F5-14"].result == "MISMATCH"
    assert res_bad["F5-15"].result == "MISMATCH"
    assert any("/Common/vs_legacy_https" in ln for ln in res_bad["F5-15"].lines)
    assert any("/Common/vs_plain_http" in ln for ln in res_bad["F5-15"].lines)


def test_f5_profile_aware_banner_check_under_stig():
    """F5-01 and F5-02 enforce approved DoD/DoW text under stig-legacy and presence-only under baseline."""
    from app.p4.banner import PRESETS

    assert _ev("f5", _F5_BASE, profile_id="baseline")["F5-01"].result == "MATCH"
    assert _ev("f5", _F5_BASE, profile_id="baseline")["F5-02"].result == "MATCH"
    assert _ev("f5", _F5_BASE, profile_id="stig-legacy")["F5-01"].result == "MISMATCH"
    assert _ev("f5", _F5_BASE, profile_id="stig-legacy")["F5-02"].result == "MISMATCH"

    dod = PRESETS["dod"].replace('"', '\\"')
    dow = PRESETS["dow"].replace('"', '\\"')
    f5_dod = _F5_BASE.replace(
        'gui-security-banner-text "Authorized use only"', f'gui-security-banner-text "{dod}"'
    ).replace(
        'banner-text "Authorized use only"', f'banner-text "{dow}"'
    )
    assert _ev("f5", f5_dod, profile_id="stig-legacy")["F5-01"].result == "MATCH"
    assert _ev("f5", f5_dod, profile_id="stig-legacy")["F5-02"].result == "MATCH"


# ---------------------------------------------------------------------------
# Cisco IOS-XE per-interface (IOS-13) & per-routing-protocol (IOS-14) tests
# ---------------------------------------------------------------------------

def test_ios_per_interface_redirects_and_proxy_arp_mixed_fails():
    """One hardened L3 interface must NOT mask a missing no ip redirects/proxy-arp on another."""
    all_good = _ios("""
interface Loopback0
 ip address 192.0.2.1 255.255.255.255
interface GigabitEthernet1
 ip address 192.0.2.10 255.255.255.0
 no ip redirects
 no ip proxy-arp
interface GigabitEthernet2
 ip address 198.51.100.10 255.255.255.0
 no ip redirects
 no ip proxy-arp
interface GigabitEthernet3
 ip address 203.0.113.10 255.255.255.0
 shutdown
line con 0
 exec-timeout 5 0
""")
    assert _ev("cisco", all_good)["IOS-13"].result == "MATCH"

    mixed_bad = _ios("""
interface GigabitEthernet1
 ip address 192.0.2.10 255.255.255.0
 no ip redirects
 no ip proxy-arp
interface Vlan20
 ip address 198.51.100.1 255.255.255.0
 no ip redirects
line con 0
 exec-timeout 5 0
""")
    r = _ev("cisco", mixed_bad)["IOS-13"]
    assert r.result == "MISMATCH"
    assert any("interface Vlan20" in ln and "no ip proxy-arp" in ln for ln in r.lines)


def test_ios_per_router_bgp_and_ospf_auth_mixed_fails():
    """Authenticated BGP neighbor / OSPF area must NOT mask an unauthenticated neighbor or area."""
    all_good = _ios("""
router bgp 65001
 neighbor CORE peer-group
 neighbor CORE password 7 01234567
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 peer-group CORE
 neighbor 192.0.2.3 remote-as 65003
 neighbor 192.0.2.3 password 7 89ABCDEF
router ospf 1
 area 0 authentication message-digest
 network 192.0.2.0 0.0.0.255 area 0
line con 0
 exec-timeout 5 0
""")
    assert _ev("cisco", all_good)["IOS-14"].result == "MATCH"

    mixed_bgp = _ios("""
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 password 7 01234567
 neighbor 192.0.2.9 remote-as 65009
line con 0
 exec-timeout 5 0
""")
    r_bgp = _ev("cisco", mixed_bgp)["IOS-14"]
    assert r_bgp.result == "MISMATCH"
    assert any("192.0.2.9" in ln for ln in r_bgp.lines)

    mixed_ospf = _ios("""
router ospf 1
 area 0 authentication message-digest
 network 192.0.2.0 0.0.0.255 area 0
 network 198.51.100.0 0.0.0.255 area 10
line con 0
 exec-timeout 5 0
""")
    r_ospf = _ev("cisco", mixed_ospf)["IOS-14"]
    assert r_ospf.result == "MISMATCH"
    assert any("area 10" in ln for ln in r_ospf.lines)


# ---------------------------------------------------------------------------
# FortiGate per-interface allowaccess tests (FGT-01)
# ---------------------------------------------------------------------------

def test_fgt_per_interface_allowaccess_mixed_good_and_bad_fails():
    """Hardened port1 (`https ssh`) must NOT mask `http` or `telnet` on port2 or another VDOM."""
    all_good = """# MMIT_SOURCE mode=full_cli
config system global
    set hostname FGT-TEST
end
config system interface
    edit "port1"
        set allowaccess ping https ssh
    next
    edit "port2"
        set allowaccess https
    next
end
config system dns
    set primary 192.0.2.53
end
"""
    assert _ev("fortinet", all_good)["FGT-01"].result == "MATCH"

    mixed_vdom_bad = """# MMIT_SOURCE mode=full_cli
config vdom
edit root
config system global
    set hostname FGT-TEST
end
config system interface
    edit "port1"
        set allowaccess ping https ssh
    next
end
next
edit tenant2
config system interface
    edit "port2"
        set allowaccess ping https http telnet
    next
end
next
end
"""
    r = _ev("fortinet", mixed_vdom_bad)["FGT-01"]
    assert r.result == "MISMATCH"
    assert any("tenant2/port2" in ln and "http" in ln and "telnet" in ln for ln in r.lines)


# ---------------------------------------------------------------------------
# PAN-OS multi-vsys / per-zone XML tests (PAN-19, PAN-20)
# ---------------------------------------------------------------------------

def test_pan_multi_vsys_zone_protection_and_log_forwarding_mixed_fails():
    """Compliant vsys1 zones and rules must NOT mask missing ZPP or log-setting in vsys2."""
    all_good = """# MMIT_SOURCE mode=full_xml
<config version="11.1.0">
  <devices><entry name="localhost.localdomain">
    <deviceconfig><system><hostname>pa-multi</hostname></system></deviceconfig>
    <vsys>
      <entry name="vsys1">
        <zone>
          <entry name="trust"><network><zone-protection-profile>ZPP-STRICT</zone-protection-profile></network></entry>
          <entry name="untrust"><network><zone-protection-profile>ZPP-STRICT</zone-protection-profile></network></entry>
        </zone>
        <rulebase><security><rules>
          <entry name="allow-https"><log-setting>SIEM-FWD</log-setting></entry>
          <entry name="legacy-disabled"><disabled>yes</disabled></entry>
        </rules></security></rulebase>
      </entry>
      <entry name="vsys2">
        <zone>
          <entry name="dmz"><network><zone-protection-profile>ZPP-DMZ</zone-protection-profile></network></entry>
        </zone>
        <rulebase><security><rules>
          <entry name="dmz-to-web"><log-setting>SIEM-FWD</log-setting></entry>
        </rules></security></rulebase>
      </entry>
    </vsys>
  </entry></devices>
</config>
"""
    res_good = _ev("paloalto", all_good)
    assert res_good["PAN-19"].result == "MATCH"
    assert res_good["PAN-20"].result == "MATCH"

    mixed_bad = all_good.replace(
        '<entry name="dmz"><network><zone-protection-profile>ZPP-DMZ</zone-protection-profile></network></entry>',
        '<entry name="dmz"><network><layer3><member>ethernet1/2</member></layer3></network></entry>',
    ).replace(
        '<entry name="dmz-to-web"><log-setting>SIEM-FWD</log-setting></entry>',
        '<entry name="dmz-to-web"><action>allow</action></entry>',
    )
    res_bad = _ev("paloalto", mixed_bad)
    assert res_bad["PAN-19"].result == "MISMATCH"
    assert any("vsys2/dmz" in ln for ln in res_bad["PAN-19"].lines)
    assert res_bad["PAN-20"].result == "MISMATCH"
    assert any("vsys2/dmz-to-web" in ln for ln in res_bad["PAN-20"].lines)


# ---------------------------------------------------------------------------
# Juniper Junos per-block checks (JUN-21, JUN-22, JUN-23)
# ---------------------------------------------------------------------------

def test_junos_per_zone_host_inbound_traffic_mixed_fails():
    """One hardened zone must NOT mask cleartext host-inbound-traffic on another zone or interface."""
    all_good = """# MMIT_SOURCE mode=full_cli
set security zones security-zone trust host-inbound-traffic system-services [ ssh https ping ]
set security zones security-zone untrust host-inbound-traffic system-services ike
set security zones security-zone untrust interfaces ge-0/0/0.0 host-inbound-traffic system-services ike
set security zones security-zone dmz host-inbound-traffic system-services telnet
deactivate security zones security-zone dmz
"""
    assert _ev("junos", all_good)["JUN-21"].result == "MATCH"

    mixed_bad = all_good + """
set security zones security-zone partner host-inbound-traffic system-services [ ssh telnet ]
set security zones security-zone untrust interfaces ge-0/0/1.0 host-inbound-traffic system-services http
"""
    res = _ev("junos", mixed_bad)["JUN-21"]
    assert res.result == "MISMATCH"
    assert any("zone/partner" in ln and "telnet" in ln for ln in res.lines), res.lines
    assert any("zone/untrust/ge-0/0/1.0" in ln and "http" in ln for ln in res.lines), res.lines

    # `system-services all` without excepting cleartext services must also fail
    all_exposed = """# MMIT_SOURCE mode=full_cli
set security zones security-zone trust host-inbound-traffic system-services all
"""
    res_all = _ev("junos", all_exposed)["JUN-21"]
    assert res_all.result == "MISMATCH"
    assert any("all" in ln and "ftp" in ln for ln in res_all.lines), res_all.lines


def test_junos_per_policy_logging_mixed_fails_and_curly_brace():
    """One logged security policy must NOT mask an unlogged zone-pair or global policy."""
    all_good = """# MMIT_SOURCE mode=full_cli
set security policies from-zone trust to-zone untrust policy allow-web match source-address any
set security policies from-zone trust to-zone untrust policy allow-web then permit
set security policies from-zone trust to-zone untrust policy allow-web then log session-init
set security policies global policy default-deny match source-address any
set security policies global policy default-deny then deny
set security policies global policy default-deny then log session-init
set security policies from-zone trust to-zone dmz policy inactive-pol then permit
deactivate security policies from-zone trust to-zone dmz policy inactive-pol
"""
    assert _ev("junos", all_good)["JUN-22"].result == "MATCH"

    mixed_bad = all_good + """
set security policies from-zone untrust to-zone dmz policy allow-partner then permit
set security policies global policy global-unlogged then reject
"""
    res = _ev("junos", mixed_bad)["JUN-22"]
    assert res.result == "MISMATCH"
    assert any("untrust->dmz/allow-partner" in ln for ln in res.lines), res.lines
    assert any("global/global-unlogged" in ln for ln in res.lines), res.lines

    # Curly-brace Junos config support
    curly = """# MMIT_SOURCE mode=full_cli
security {
    policies {
        from-zone trust to-zone untrust {
            policy logged-ok {
                then {
                    permit;
                    log {
                        session-close;
                    }
                }
            }
            policy missing-log {
                then {
                    permit;
                }
            }
        }
    }
}
"""
    res_curly = _ev("juniper", curly)["JUN-22"]
    assert res_curly.result == "MISMATCH"
    assert any("trust->untrust/missing-log" in ln for ln in res_curly.lines), res_curly.lines


def test_junos_per_gateway_ike_ipsec_proposals_mixed_fails():
    """One strong IKE gateway/IPsec VPN must NOT mask a weak gateway, proposal-set, or PFS group."""
    all_good = """# MMIT_SOURCE mode=full_cli
set security ike proposal IKE-STRONG authentication-algorithm sha-256
set security ike proposal IKE-STRONG encryption-algorithm aes-256-cbc
set security ike proposal IKE-STRONG dh-group group19
set security ike policy IKE-POL-STRONG proposals IKE-STRONG
set security ike gateway GW-PRIMARY ike-policy IKE-POL-STRONG
set security ike gateway GW-PRIMARY version v2-only
set security ipsec proposal IPSEC-STRONG authentication-algorithm hmac-sha-256-128
set security ipsec proposal IPSEC-STRONG encryption-algorithm aes-256-gcm
set security ipsec policy IPSEC-POL-STRONG perfect-forward-secrecy keys group19
set security ipsec policy IPSEC-POL-STRONG proposals IPSEC-STRONG
set security ipsec vpn VPN-PRIMARY ike gateway GW-PRIMARY
set security ipsec vpn VPN-PRIMARY ike ipsec-policy IPSEC-POL-STRONG
"""
    assert _ev("junos", all_good)["JUN-23"].result == "MATCH"

    mixed_bad = all_good + """
set security ike proposal IKE-WEAK authentication-algorithm sha1
set security ike proposal IKE-WEAK encryption-algorithm 3des-cbc
set security ike proposal IKE-WEAK dh-group group2
set security ike policy IKE-POL-WEAK proposals IKE-WEAK
set security ike gateway GW-LEGACY ike-policy IKE-POL-WEAK
set security ike gateway GW-LEGACY version v1-only
set security ipsec proposal IPSEC-WEAK authentication-algorithm hmac-sha1-96
set security ipsec proposal IPSEC-WEAK encryption-algorithm 3des-cbc
set security ipsec policy IPSEC-POL-WEAK perfect-forward-secrecy keys group2
set security ipsec policy IPSEC-POL-WEAK proposals IPSEC-WEAK
set security ipsec vpn VPN-LEGACY ike gateway GW-LEGACY
set security ipsec vpn VPN-LEGACY ike ipsec-policy IPSEC-POL-WEAK
"""
    res = _ev("junos", mixed_bad)["JUN-23"]
    assert res.result == "MISMATCH"
    assert any("ike-gateway GW-LEGACY" in ln and "v1-only" in ln and "sha1" in ln for ln in res.lines), res.lines
    assert any("ipsec-vpn VPN-LEGACY" in ln and "group2" in ln and "hmac-sha1-96" in ln for ln in res.lines), res.lines


# ---------------------------------------------------------------------------
# pfSense per-interface (PFS-11) & per-rulebase (PFS-12, PFS-13) tests
# ---------------------------------------------------------------------------

def _pfsense_xml(interfaces_xml: str, filter_xml: str) -> str:
    return f"""# MMIT_SOURCE mode=full_cli
<?xml version="1.0"?>
<pfsense>
<system>
  <hostname>edge-pf</hostname>
  <timeservers>192.0.2.123</timeservers>
  <webgui><protocol>https</protocol><session_timeout>10</session_timeout></webgui>
  <ssh><enable>enabled</enable><sshdkeyonly>enabled</sshdkeyonly></ssh>
  <user><name>admin</name><uid>0</uid><disabled/></user>
</system>
<syslog><enable/><remoteserver>192.0.2.50</remoteserver></syslog>
<snmpd/>
<interfaces>
{interfaces_xml}
</interfaces>
<filter>
{filter_xml}
</filter>
</pfsense>
"""


def test_pfsense_per_interface_wan_blockpriv_blockbogons_mixed_fails():
    """Hardened primary WAN must NOT mask a secondary WAN missing blockpriv or blockbogons."""
    good_if = """
  <wan><if>vtnet0</if><descr>WAN</descr><enable/><blockpriv/><blockbogons/></wan>
  <opt1><if>vtnet2</if><descr>WAN2</descr><enable/><gateway>WAN2GW</gateway><blockpriv/><blockbogons/></opt1>
  <lan><if>vtnet1</if><descr>LAN</descr><enable/></lan>
"""
    good_rules = """
  <rule><tracker>1</tracker><type>pass</type><interface>wan</interface><source><address>MGMT</address></source><destination><network>wanip</network><port>443</port></destination><log/><descr>mgmt-https</descr></rule>
"""
    res_ok = _ev("pfsense", _pfsense_xml(good_if, good_rules))
    assert res_ok["PFS-11"].result == "MATCH"

    bad_if = """
  <wan><if>vtnet0</if><descr>WAN</descr><enable/><blockpriv/><blockbogons/></wan>
  <opt1><if>vtnet2</if><descr>WAN2</descr><enable/><gateway>WAN2GW</gateway><blockpriv/></opt1>
  <lan><if>vtnet1</if><descr>LAN</descr><enable/></lan>
"""
    res_bad = _ev("pfsense", _pfsense_xml(bad_if, good_rules))["PFS-11"]
    assert res_bad.result == "MISMATCH"
    assert any("opt1" in ln and "blockbogons" in ln for ln in res_bad.lines), res_bad.lines


def test_pfsense_per_rulebase_permissive_and_logging_mixed_fails():
    """Scoped logged WAN rule must NOT mask an unrestricted any->any WAN rule or unlogged active rule."""
    ifaces = "<wan><if>vtnet0</if><descr>WAN</descr><enable/><blockpriv/><blockbogons/></wan><lan><if>vtnet1</if><enable/></lan>"
    all_good_rules = """
  <rule><tracker>10</tracker><type>pass</type><interface>wan</interface><source><address>MGMT</address></source><destination><network>wanip</network><port>443</port></destination><log/><descr>mgmt-https</descr></rule>
  <rule><tracker>11</tracker><type>pass</type><interface>wan</interface><source><any/></source><destination><any/></destination><disabled/><descr>disabled-any</descr></rule>
"""
    res_ok = _ev("pfsense", _pfsense_xml(ifaces, all_good_rules))
    assert res_ok["PFS-12"].result == "MATCH"
    assert res_ok["PFS-13"].result == "MATCH"

    mixed_bad_rules = all_good_rules + """
  <rule><tracker>12</tracker><type>pass</type><interface>wan</interface><source><any/></source><destination><network>wanip</network><port>22</port></destination><log/><descr>open-ssh</descr></rule>
  <rule><tracker>13</tracker><type>pass</type><interface>lan</interface><source><network>lan</network></source><destination><any/></destination><descr>unlogged-lan</descr></rule>
"""
    res_bad = _ev("pfsense", _pfsense_xml(ifaces, mixed_bad_rules))
    assert res_bad["PFS-12"].result == "MISMATCH"
    assert any("open-ssh" in ln and "22" in ln for ln in res_bad["PFS-12"].lines), res_bad["PFS-12"].lines
    assert res_bad["PFS-13"].result == "MISMATCH"
    assert any("unlogged-lan" in ln for ln in res_bad["PFS-13"].lines), res_bad["PFS-13"].lines


# ---------------------------------------------------------------------------
# Cisco FTD per-interface (FTD-10) & per-rulebase (FTD-09, FTD-11) tests
# ---------------------------------------------------------------------------

_FTD_BASE = """# MMIT_SOURCE mode=full_api
# MMIT_FTD_FDM export (read-only REST)
hostname[0].hostname = edge-ftd
ntp[0].enabled = true
timezone[0].timeZoneObject.name = America/Chicago
logsettings[0].syslogServerLogFilter.dataLogging.syslogServers[0].name = log1
httpaccess[0].networkObjects[0].name = mgmt-net
sshaccess[0].networkObjects[0].name = mgmt-net
snmp[0].community = null
accesspolicy[0].defaultAction.action = DENY
"""


def test_ftd_per_interface_posture_mixed_fails():
    """Hardened outside interface must NOT mask an enabled data interface lacking securityZone or antiSpoofing."""
    all_good = _FTD_BASE + """
interfaces[0].name = outside
interfaces[0].hardwareName = GigabitEthernet0/0
interfaces[0].enabled = true
interfaces[0].managementOnly = false
interfaces[0].securityZone.name = outside_zone
interfaces[0].antiSpoofing = true
interfaces[1].name = null
interfaces[1].hardwareName = GigabitEthernet0/2
interfaces[1].enabled = false
interfaces[1].managementOnly = false
interfaces[1].securityZone = null
accesspolicy[0].rule[0].name = allow-web
accesspolicy[0].rule[0].enabled = true
accesspolicy[0].rule[0].ruleAction = PERMIT
accesspolicy[0].rule[0].eventLogAction = LOG_FLOW_END
"""
    assert _ev("ftd", all_good)["FTD-10"].result == "MATCH"

    mixed_bad = all_good + """
interfaces[2].name = dmz
interfaces[2].hardwareName = GigabitEthernet0/1
interfaces[2].enabled = true
interfaces[2].managementOnly = false
interfaces[2].securityZone = null
interfaces[2].antiSpoofing = false
"""
    res = _ev("ftd", mixed_bad)["FTD-10"]
    assert res.result == "MISMATCH"
    assert any("dmz" in ln and "unassigned securityZone" in ln and "antiSpoofing=false" in ln for ln in res.lines), res.lines


def test_ftd_per_rulebase_logging_and_permissive_mixed_fails():
    """Logged scoped FTD rule must NOT mask an active LOG_NONE, TRUST, or PERMIT any->any rule; disabled rules skipped."""
    all_good = _FTD_BASE + """
accesspolicy[0].rule[0].name = allow-web
accesspolicy[0].rule[0].enabled = true
accesspolicy[0].rule[0].ruleAction = PERMIT
accesspolicy[0].rule[0].eventLogAction = LOG_FLOW_END
accesspolicy[0].rule[0].sourceNetworks[0].name = corp-net
accesspolicy[0].rule[0].destinationNetworks[0].name = web-srv
accesspolicy[0].rule[0].destinationPorts[0].name = HTTPS
accesspolicy[0].rule[1].name = disabled-legacy
accesspolicy[0].rule[1].enabled = false
accesspolicy[0].rule[1].ruleAction = TRUST
accesspolicy[0].rule[1].eventLogAction = LOG_NONE
accesspolicy[0].rule[1].sourceNetworks[0].name = any-ipv4
accesspolicy[0].rule[1].destinationNetworks[0].name = any-ipv4
"""
    res_ok = _ev("ftd", all_good)
    assert res_ok["FTD-09"].result == "MATCH"
    assert res_ok["FTD-11"].result == "MATCH"

    mixed_bad = all_good + """
accesspolicy[0].rule[2].name = wide-open
accesspolicy[0].rule[2].enabled = true
accesspolicy[0].rule[2].ruleAction = PERMIT
accesspolicy[0].rule[2].eventLogAction = LOG_NONE
accesspolicy[0].rule[2].sourceNetworks[0].name = any-ipv4
accesspolicy[0].rule[2].destinationNetworks[0].name = any-ipv4
accesspolicy[0].rule[3].name = bypass-ips
accesspolicy[0].rule[3].enabled = true
accesspolicy[0].rule[3].ruleAction = TRUST
accesspolicy[0].rule[3].eventLogAction = LOG_BOTH
"""
    res_bad = _ev("ftd", mixed_bad)
    assert res_bad["FTD-09"].result == "MISMATCH"
    assert any("wide-open" in ln and "LOG_NONE" in ln for ln in res_bad["FTD-09"].lines), res_bad["FTD-09"].lines
    assert res_bad["FTD-11"].result == "MISMATCH"
    assert any("wide-open" in ln and "any -> any" in ln for ln in res_bad["FTD-11"].lines), res_bad["FTD-11"].lines
    assert any("bypass-ips" in ln and "TRUST" in ln for ln in res_bad["FTD-11"].lines), res_bad["FTD-11"].lines


# ---------------------------------------------------------------------------
# MikroTik RouterOS per-block checks (/ip service, /ip firewall filter, /ip ssh)
# ---------------------------------------------------------------------------

_ROS_BASE = """# MMIT_SOURCE mode=full_cli
/ip service set telnet available-from="" disabled=yes port=23
/ip service set ftp available-from="" disabled=yes port=21
/ip service set www available-from="" disabled=yes port=80
/ip service set api available-from="" disabled=yes port=8728
/ip service set ssh available-from=192.0.2.0/24 disabled=no port=22
/ip ssh set strong-crypto=yes always-allow-password-login=no
/ip firewall filter add chain=input action=accept src-address-list=MGMT dst-port=22 protocol=tcp comment="mgmt-ssh"
/ip firewall filter add chain=input action=drop in-interface=ether1 comment="drop-rest"
/system ntp client set enabled=yes servers=192.0.2.123
/system logging action set 3 name=remote remote=192.0.2.50 target=remote
/snmp set enabled=no
/tool mac-server set allowed-interface-list=none
/tool bandwidth-server set enabled=no
/system note set note="Authorized use only" show-at-login=yes
/user settings set minimum-password-length=15
/user add group=full name=ops
"""


def test_mikrotik_ip_service_and_ssh_mixed_good_bad_fails():
    """Restricted ssh must NOT mask unrestricted winbox or reordered disabled=no; strong-crypto must NOT mask always-allow-password-login=yes."""
    ok = _ev("mikrotik", _ROS_BASE)
    assert ok["ROS-01"].result == "MATCH"
    assert ok["ROS-05"].result == "MATCH"
    assert ok["ROS-14"].result == "MATCH"

    # Reordered attributes (disabled=no before available-from) + wildcard winbox + weak SSH flag
    mixed_bad = _ROS_BASE + """
/ip service set winbox disabled=no available-from=0.0.0.0/0 port=8291
/ip service set telnet disabled=no port=23 available-from=192.0.2.0/24
/ip ssh set strong-crypto=yes always-allow-password-login=yes
"""
    bad = _ev("mikrotik", mixed_bad)
    assert bad["ROS-01"].result == "MISMATCH"
    assert bad["ROS-05"].result == "MISMATCH"
    assert any("winbox" in ln and "0.0.0.0/0" in ln for ln in bad["ROS-05"].lines), bad["ROS-05"].lines
    assert bad["ROS-14"].result == "MISMATCH"
    assert any("always-allow-password-login=yes" in ln for ln in bad["ROS-14"].lines), bad["ROS-14"].lines


def test_mikrotik_firewall_filter_mixed_good_bad_fails():
    """Scoped mgmt-ssh rule must NOT mask an unrestricted input accept rule; disabled bad rule is skipped."""
    ok_with_disabled = _ROS_BASE + """
/ip firewall filter add chain=input action=accept dst-port=8291 protocol=tcp disabled=yes comment="disabled-winbox"
"""
    ok = _ev("mikrotik", ok_with_disabled)
    assert ok["ROS-16"].result == "MATCH"
    assert ok["ROS-17"].result == "MATCH"

    mixed_bad = _ROS_BASE + """
/ip firewall filter add chain=input action=accept dst-port=8291 protocol=tcp comment="open-winbox"
/ip firewall filter add chain=input action=accept comment="open-all"
"""
    bad = _ev("mikrotik", mixed_bad)["ROS-17"]
    assert bad.result == "MISMATCH"
    assert any("open-winbox" in ln and "8291" in ln for ln in bad.lines), bad.lines
    assert any("open-all" in ln for ln in bad.lines), bad.lines


# ---------------------------------------------------------------------------
# VyOS per-block checks (set service ssh, set firewall, set service ntp/syslog)
# ---------------------------------------------------------------------------

_VYOS_BASE = """# MMIT_SOURCE mode=full_cli
set firewall ipv4 input filter default-action 'drop'
set firewall ipv4 input filter rule 10 action 'accept'
set firewall ipv4 input filter rule 10 destination port '22'
set firewall ipv4 input filter rule 10 protocol 'tcp'
set firewall ipv4 input filter rule 10 source group address-group 'MGMT'
set service ntp server 192.0.2.123
set service ssh listen-address '198.51.100.2'
set service ssh disable-password-authentication
set service ssh ciphers 'aes256-gcm@openssh.com'
set system host-name 'edge-rtr1'
set system login banner pre-login 'Authorized use only'
set system login user ops authentication public-keys k type 'ssh-ed25519'
set system syslog remote 192.0.2.50 facility all level 'info'
"""


def test_vyos_ssh_listen_and_ciphers_mixed_good_bad_fails():
    """Specific SSH listen-address and strong cipher must NOT mask a second wildcard listen-address or weak cipher."""
    ok = _ev("vyos", _VYOS_BASE)
    assert ok["VYOS-06"].result == "MATCH"
    assert ok["VYOS-07"].result == "MATCH"

    mixed_bad = _VYOS_BASE + """
set service ssh listen-address '0.0.0.0'
set service ssh ciphers 'aes128-cbc'
"""
    bad = _ev("vyos", mixed_bad)
    assert bad["VYOS-06"].result == "MISMATCH"
    assert any("0.0.0.0" in ln for ln in bad["VYOS-06"].lines), bad["VYOS-06"].lines
    assert bad["VYOS-07"].result == "MISMATCH"
    assert any("aes128-cbc" in ln for ln in bad["VYOS-07"].lines), bad["VYOS-07"].lines


def test_vyos_firewall_ipv4_ipv6_and_rules_mixed_good_bad_fails():
    """IPv4 input default-action drop must NOT mask IPv6 input accept, and scoped rule 10 must NOT mask open rule 20."""
    ok_with_disabled = _VYOS_BASE + """
set firewall ipv6 input filter default-action 'drop'
set firewall ipv4 input filter rule 30 action 'accept'
set firewall ipv4 input filter rule 30 disable
"""
    ok = _ev("vyos", ok_with_disabled)
    assert ok["VYOS-09"].result == "MATCH"
    assert ok["VYOS-11"].result == "MATCH"

    mixed_bad = _VYOS_BASE + """
set firewall ipv6 input filter default-action 'accept'
set firewall ipv4 input filter rule 20 action 'accept'
set firewall ipv4 input filter rule 20 destination port '22'
set firewall ipv4 input filter rule 20 protocol 'tcp'
"""
    bad = _ev("vyos", mixed_bad)
    assert bad["VYOS-09"].result == "MISMATCH"
    assert any("ipv6/input" in ln and "accept" in ln for ln in bad["VYOS-09"].lines), bad["VYOS-09"].lines
    assert bad["VYOS-11"].result == "MISMATCH"
    assert any("rule[20]" in ln and "22" in ln for ln in bad["VYOS-11"].lines), bad["VYOS-11"].lines


def test_vyos_ntp_and_syslog_mixed_good_bad_fails():
    """Valid NTP server and remote syslog must NOT mask wildcard NTP allow-client or loopback syslog target."""
    ok = _ev("vyos", _VYOS_BASE)
    assert ok["VYOS-03"].result == "MATCH"
    assert ok["VYOS-04"].result == "MATCH"

    mixed_bad = _VYOS_BASE + """
set service ntp allow-client address '0.0.0.0/0'
set system syslog host 127.0.0.1 facility all level 'info'
"""
    bad = _ev("vyos", mixed_bad)
    assert bad["VYOS-03"].result == "MISMATCH"
    assert any("127.0.0.1" in ln for ln in bad["VYOS-03"].lines), bad["VYOS-03"].lines
    assert bad["VYOS-04"].result == "MISMATCH"
    assert any("0.0.0.0/0" in ln for ln in bad["VYOS-04"].lines), bad["VYOS-04"].lines

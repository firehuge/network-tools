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

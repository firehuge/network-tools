"""Tests for v1810 Firewall VTI/DNS-Cookie/SSH-CA/IXP-RS Suite (FWV76A-FWV76D)."""
from __future__ import annotations

from app.p4 import (
    fw_enterprise_ipsec_vti_bgp_route_based_tunnel_fw_auditor as fw76a,
    fw_enterprise_dns_cookies_rrl_amplification_defense_fw_auditor as fw76b,
    fw_enterprise_network_ssh_ca_fido2_fips_kex_admin_fw_auditor as fw76c,
    fw_enterprise_ixp_route_server_bgp_addpath_rpki_fw_auditor as fw76d,
)


def test_fw76a_ipsec_vti_bgp_pass_and_fail():
    ok = fw76a.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "VTI" in fw76a.render_markdown(ok)

    bad = fw76a.evaluate_targets([{
        "name": "legacy-ikev1-vti-02",
        "platform": "legacy-ikev1",
        "cidr": "198.51.100.161/32",
        "ikev2_pfs_aes256gcm_enforced": False,
        "esp_anti_replay_window_enabled": False,
        "bgp_over_vti_auth_max_prefix": False,
        "dpd_bfd_fast_failover_active": False,
        "vti_mss_clamp_and_siem_alerts": True,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw76b_dns_cookies_rrl_pass_and_fail():
    ok = fw76b.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "RFC 7873" in fw76b.render_markdown(ok)

    bad = fw76b.evaluate_targets([{
        "name": "open-resolver-edge-02",
        "platform": "unhardened-dns",
        "cidr": "203.0.113.162/32",
        "open_recursion_disabled_edge": False,
        "dns_cookies_rfc7873_enforced": False,
        "rrl_rate_limit_and_slip_active": False,
        "edns0_1232_and_any_chaos_blocked": True,
        "dns_amp_anomaly_siem_streamed": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw76c_network_ssh_ca_fido2_pass_and_fail():
    ok = fw76c.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "FIDO2" in fw76c.render_markdown(ok)

    bad = fw76c.evaluate_targets([{
        "name": "legacy-static-ssh-02",
        "platform": "ssh-sha1-cbc",
        "cidr": "198.51.100.163/32",
        "short_lived_ssh_ca_certs_only": False,
        "fips_kex_and_aead_ciphers_only": False,
        "fido2_sk_hardware_key_enforced": False,
        "ssh_port_and_agent_fwd_disabled": False,
        "ssh_session_cmd_audit_siem": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 0


def test_fw76d_ixp_route_server_rpki_pass_and_fail():
    ok = fw76d.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "RPKI" in fw76d.render_markdown(ok)

    bad = fw76d.evaluate_targets([{
        "name": "unfiltered-ixp-border-02",
        "platform": "no-rpki-border",
        "cidr": "203.0.113.164/32",
        "rpki_invalid_strict_drop": False,
        "irr_peeringdb_max_prefix_strict": False,
        "rfc9234_bgp_roles_otc_enforced": False,
        "gtsm_ttl255_and_tcp_ao_enabled": False,
        "graceful_shutdown_and_bmp_siem": True,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15

"""Tests for v1800 Firewall Milestone 180 Mega-Suite (FWV75A-FWV75D)."""
from __future__ import annotations

from app.p4 import (
    fw_enterprise_ebpf_xdp_nftables_host_kernel_fw_auditor as fw75a,
    fw_enterprise_iccp_tase2_iec104_scada_control_center_fw_auditor as fw75b,
    fw_enterprise_sdn_openflow_pcep_bgpls_control_plane_fw_auditor as fw75c,
    fw_enterprise_dmvpn_flexvpn_nhrp_phase3_ipsec_fw_auditor as fw75d,
)


def test_fw75a_ebpf_xdp_nftables_pass_and_fail():
    ok = fw75a.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "XDP" in fw75a.render_markdown(ok)

    bad = fw75a.evaluate_targets([{
        "name": "edge-unhardened-linux-02",
        "platform": "ubuntu-iptables",
        "cidr": "198.51.100.151/32",
        "unprivileged_bpf_disabled": False,
        "nftables_default_drop_enforced": False,
        "xdp_line_rate_ddos_active": False,
        "egress_host_filtering_enforced": False,
        "bpf_prog_load_audit_siem": True,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw75b_iccp_tase2_iec104_pass_and_fail():
    ok = fw75b.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "ICCP" in fw75b.render_markdown(ok)

    bad = fw75b.evaluate_targets([{
        "name": "legacy-iec104-link-02",
        "platform": "cleartext-iec104",
        "cidr": "203.0.113.152/32",
        "iec62351_3_tls_mtls_enforced": False,
        "asdu_dpi_write_command_guarded": False,
        "iccp_blt_least_privilege_strict": False,
        "nerc_cip_esp_dmz_terminated": True,
        "scada_session_replay_siem": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw75c_sdn_openflow_pcep_bgpls_pass_and_fail():
    ok = fw75c.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "OpenFlow" in fw75c.render_markdown(ok)

    bad = fw75c.evaluate_targets([{
        "name": "legacy-openflow-ctrl-02",
        "platform": "cleartext-openflow",
        "cidr": "198.51.100.153/32",
        "openflow_mtls_6653_enforced": False,
        "pceps_tls_and_tcp_ao_active": False,
        "bgpls_topology_leak_blocked": False,
        "northbound_api_rbac_oob_vrf": False,
        "rogue_flow_injection_siem": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 0


def test_fw75d_dmvpn_flexvpn_nhrp_pass_and_fail():
    ok = fw75d.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "DMVPN" in fw75d.render_markdown(ok)

    bad = fw75d.evaluate_targets([{
        "name": "legacy-ikev1-dmvpn-hub-02",
        "platform": "cisco-ikev1-psk",
        "cidr": "203.0.113.154/32",
        "ikev2_pki_aes256gcm_no_psk": False,
        "nhrp_auth_and_reg_spoof_guard": False,
        "fvrf_ivrf_separation_enforced": False,
        "overlay_routing_auth_max_prefix": False,
        "spoke_shortcut_zbfw_and_siem": True,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15

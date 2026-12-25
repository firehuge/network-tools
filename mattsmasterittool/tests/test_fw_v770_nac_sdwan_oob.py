"""Unit tests for Campus NAC 802.1X, SD-WAN Overlay & OOB/BMC Air-Gap Auditors."""
from __future__ import annotations

from app.p4.fw_campus_nac_8021x_mab_auditor import audit_campus_nac_switches, render_campus_nac_markdown
from app.p4.fw_oob_bmc_console_airgap_auditor import audit_oob_bmc_enclaves, render_oob_bmc_markdown
from app.p4.fw_sdwan_overlay_sla_ipsec_auditor import audit_sdwan_overlays, render_sdwan_overlay_markdown


def test_campus_nac_flags_missing_dot1x_and_dai():
    res = audit_campus_nac_switches([
        {"name": "idf-2f-sw01", "dot1x_closed_mode": False, "mab_profiling_quarantine": False, "dhcp_snooping_dai": False, "port_security_mac_limit": False, "bpdu_guard_enabled": False, "unused_ports_shutdown": False},
    ])
    assert res["nac_compliant"] is False
    assert res["missing_dot1x_closed"] == 1
    assert "idf-2f-sw01" in render_campus_nac_markdown(res)


def test_sdwan_overlay_flags_uninspected_dia():
    res = audit_sdwan_overlays([
        {"name": "branch-west-01", "ipsec_aes256_gcm": False, "vrf_segmentation_enforced": False, "dia_cloud_firewall_inspected": False, "dual_underlay_active": False, "control_plane_cert_auth": False, "sla_failover_ms": 3000},
    ])
    assert res["sdwan_compliant"] is False
    assert res["uninspected_dia_branches"] == 1
    assert "branch-west-01" in render_sdwan_overlay_markdown(res)


def test_oob_bmc_flags_internet_exposed_mgmt():
    res = audit_oob_bmc_enclaves([
        {"name": "dc-oob-01", "dedicated_oob_vrf_vlan": False, "mfa_bastion_only": False, "no_internet_routable_mgmt": False, "ssh_v2_fips_ciphers_only": False, "default_creds_rotated": False, "syslog_audit_enabled": False},
    ])
    assert res["oob_hardened"] is False
    assert res["internet_exposed_mgmt"] == 1
    assert "dc-oob-01" in render_oob_bmc_markdown(res)

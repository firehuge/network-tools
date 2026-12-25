"""Unit tests for v13.6.0 Firewall Suite (Private 5G/CBRS MEC Slicing, SEG DMARC/DKIM/MTA-STS, Bastion Ephemeral SSH-CA, Mgmt-Plane NETCONF/SNMPv3)."""
from app.p4.fw_enterprise_private_5g_cbrs_mec_sim_slicing_firewall_auditor import audit_private_5g_cbrs_mec_slice, render_markdown as md_5g
from app.p4.fw_enterprise_email_gateway_seg_dmarc_dkim_mta_sts_bimi_auditor import audit_seg_dmarc_dkim_mtasts, render_markdown as md_seg
from app.p4.fw_enterprise_bastion_jump_host_ssh_cert_ca_session_recording_auditor import audit_bastion_ssh_ca_recording, render_markdown as md_bst
from app.p4.fw_enterprise_network_time_snmpv3_netconf_restconf_mgmt_plane_hardening_auditor import audit_net_mgmt_plane_hardening, render_markdown as md_mg


def test_private_5g_cbrs_mec_slice_auditor():
    rep = audit_private_5g_cbrs_mec_slice()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Private 5G / CBRS & MEC Network-Slicing Firewall Audit" in md_5g(rep)


def test_seg_dmarc_dkim_mtasts_auditor():
    rep = audit_seg_dmarc_dkim_mtasts()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Secure Email Gateway (SEG) DMARC p=reject, DKIM & MTA-STS Audit" in md_seg(rep)


def test_bastion_ssh_ca_recording_auditor():
    rep = audit_bastion_ssh_ca_recording()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Bastion / Jump-Host Ephemeral SSH-CA & Recording Audit" in md_bst(rep)


def test_net_mgmt_plane_hardening_auditor():
    rep = audit_net_mgmt_plane_hardening()
    assert rep["total_cohorts"] == 2
    assert rep["critical_cohorts"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Mgmt-Plane NETCONF/RESTCONF TLS & SNMPv3 Hardening Audit" in md_mg(rep)

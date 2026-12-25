"""Unit tests for v12.4.0 Firewall Suite (DDoS BGP Scrubbing/RTBH/FlowSpec, Remote-Access VPN MFA/HIP, VoIP SBC SIPS/SRTP Toll-Fraud, Campus 802.1X NAC Closed-Mode)."""
from app.p4.fw_enterprise_ddos_volumetric_bgp_scrubbing_rtbh_flowspec_auditor import audit_ddos_scrubbing_rtbh_flowspec, render_markdown as md_ddos
from app.p4.fw_enterprise_remote_access_vpn_posture_hip_mfa_split_tunnel_auditor import audit_ravpn_mfa_hip_split_tunnel, render_markdown as md_vpn
from app.p4.fw_enterprise_voip_sip_sbc_srtp_tls_toll_fraud_perimeter_auditor import audit_voip_sbc_sips_srtp_toll_fraud, render_markdown as md_voip
from app.p4.fw_enterprise_campus_8021x_nac_mab_quarantine_vlan_enforcement_auditor import audit_campus_8021x_nac_closed_mode, render_markdown as md_nac


def test_ddos_scrubbing_rtbh_flowspec_auditor():
    rep = audit_ddos_scrubbing_rtbh_flowspec()
    assert rep["total_edges"] == 2
    assert rep["critical_edges"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DDoS Volumetric Scrubbing, BGP RTBH & FlowSpec Mitigation Audit" in md_ddos(rep)


def test_ravpn_mfa_hip_split_tunnel_auditor():
    rep = audit_ravpn_mfa_hip_split_tunnel()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Remote-Access VPN MFA, Device-HIP Posture & Split-Tunnel Audit" in md_vpn(rep)


def test_voip_sbc_sips_srtp_toll_fraud_auditor():
    rep = audit_voip_sbc_sips_srtp_toll_fraud()
    assert rep["total_sbcs"] == 2
    assert rep["critical_sbcs"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise VoIP / SIP Trunking SBC, SIPS-TLS/SRTP & Toll-Fraud Shield Audit" in md_voip(rep)


def test_campus_8021x_nac_closed_mode_auditor():
    rep = audit_campus_8021x_nac_closed_mode()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Campus 802.1X NAC, Closed-Mode Enforcement & Rogue-Port Quarantine Audit" in md_nac(rep)

"""Unit tests for v14.2.0 Firewall Suite (DC BGP EVPN-VXLAN Underlay, Remote-Access VPN Always-On/HIP, Host Microsegmentation Ringfencing, SD-WAN Branch DIA/SASE Breakout)."""
from app.p4.fw_enterprise_dc_evpn_vxlan_bgp_underlay_mac_mobility_storm_auditor import audit_dc_evpn_vxlan_underlay, render_markdown as md_evpn
from app.p4.fw_enterprise_remote_access_vpn_alwayson_split_tunnel_cert_posture_auditor import audit_ravpn_alwayson_splittunnel_hip, render_markdown as md_ravpn
from app.p4.fw_enterprise_network_microsegmentation_host_agent_illumio_guardicore_auditor import audit_host_microseg_illumio_ringfence, render_markdown as md_microseg
from app.p4.fw_enterprise_sdwan_branch_local_breakout_dia_zscaler_prisma_auditor import audit_sdwan_branch_dia_sase_breakout, render_markdown as md_sddia


def test_dc_evpn_vxlan_underlay_auditor():
    rep = audit_dc_evpn_vxlan_underlay()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Data-Center BGP EVPN-VXLAN Underlay Auth & MAC-Mobility Audit" in md_evpn(rep)


def test_ravpn_alwayson_splittunnel_hip_auditor():
    rep = audit_ravpn_alwayson_splittunnel_hip()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Remote-Access VPN Always-On, Split-Tunnel & HIP Cert-Posture Audit" in md_ravpn(rep)


def test_host_microseg_illumio_ringfence_auditor():
    rep = audit_host_microseg_illumio_ringfence()
    assert rep["total_groups"] == 2
    assert rep["critical_groups"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Host-Based Microsegmentation (Illumio / Guardicore) Ringfencing Audit" in md_microseg(rep)


def test_sdwan_branch_dia_sase_breakout_auditor():
    rep = audit_sdwan_branch_dia_sase_breakout()
    assert rep["total_regions"] == 2
    assert rep["critical_regions"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SD-WAN Branch DIA Local Breakout & SASE Tunnel-Failover Audit" in md_sddia(rep)

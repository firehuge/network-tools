"""Unit tests for v14.1.0 Firewall Suite (AI/GPU InfiniBand-RoCEv2 Fabric, LEO Satcom/5G Backup WAN IPsec, DoH/DoT/QUIC Egress Bypass Guard, Multi-Cloud TGW/vWAN Hub Inspection)."""
from app.p4.fw_enterprise_ai_gpu_cluster_infiniband_rocev2_fabric_isolation_auditor import audit_ai_gpu_rocev2_infiniband_fabric, render_markdown as md_ai
from app.p4.fw_enterprise_leo_satellite_starlink_cellular_5g_backup_wan_ipsec_auditor import audit_leo_satcom_5g_backup_wan, render_markdown as md_leo
from app.p4.fw_enterprise_dns_over_https_doh_dot_bypass_blocking_inspection_auditor import audit_doh_dot_quic_egress_bypass, render_markdown as md_doh
from app.p4.fw_enterprise_multi_cloud_transit_gateway_hub_spoke_inspection_auditor import audit_multicloud_tgw_vwan_hub, render_markdown as md_tgw


def test_ai_gpu_rocev2_infiniband_fabric_auditor():
    rep = audit_ai_gpu_rocev2_infiniband_fabric()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise AI / GPU Cluster (InfiniBand / RoCEv2 / RDMA) Fabric Isolation Audit" in md_ai(rep)


def test_leo_satcom_5g_backup_wan_auditor():
    rep = audit_leo_satcom_5g_backup_wan()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise LEO Satellite (Starlink) & 5G/LTE Backup WAN Overlay IPsec Audit" in md_leo(rep)


def test_doh_dot_quic_egress_bypass_auditor():
    rep = audit_doh_dot_quic_egress_bypass()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Unsanctioned DoH / DoT / QUIC-HTTP3 Egress Bypass Guard Audit" in md_doh(rep)


def test_multicloud_tgw_vwan_hub_auditor():
    rep = audit_multicloud_tgw_vwan_hub()
    assert rep["total_hubs"] == 2
    assert rep["critical_hubs"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Multi-Cloud Hub-and-Spoke Transit Gateway Inspection Audit" in md_tgw(rep)

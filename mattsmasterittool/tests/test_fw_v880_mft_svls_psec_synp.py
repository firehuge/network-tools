"""Unit tests for v8.8.0 Firewall Suite (MFT/SFTP, Serverless VPC Egress, PhysSec VLAN, Synthetic Probes)."""
from app.p4.fw_managed_file_transfer_sftp_as2_gateway_auditor import audit_mft_sftp_gateway, render_markdown as md_mft
from app.p4.fw_cloud_serverless_vpc_connector_egress_auditor import audit_serverless_vpc_egress, render_markdown as md_svls
from app.p4.fw_branch_sd_branch_poe_cam_physsec_auditor import audit_physsec_network, render_markdown as md_psec
from app.p4.fw_network_synthetic_probe_bgp_looking_glass_auditor import audit_synthetic_probe_visibility, render_markdown as md_synp


def test_mft_sftp_gateway_auditor():
    rep = audit_mft_sftp_gateway()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Managed File Transfer (MFT) & SFTP/AS2 Perimeter Audit" in md_mft(rep)


def test_serverless_vpc_egress_auditor():
    rep = audit_serverless_vpc_egress()
    assert rep["total_groups"] == 2
    assert rep["critical_groups"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Serverless VPC Connector & Egress Firewall Audit" in md_svls(rep)


def test_physsec_network_auditor():
    rep = audit_physsec_network()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Physical Security Network (CCTV, Badge PACS & PoE) Audit" in md_psec(rep)


def test_synthetic_probe_visibility_auditor():
    rep = audit_synthetic_probe_visibility()
    assert rep["total_suites"] == 2
    assert rep["critical_suites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Network Synthetic Monitoring & BGP/SLA Path-Visibility Audit" in md_synp(rep)

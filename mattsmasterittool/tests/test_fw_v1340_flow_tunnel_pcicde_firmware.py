"""Unit tests for v13.4.0 Firewall Suite (NetFlow/IPFIX/VPC Flow Visibility, GRE/IPIP/VXLAN Anti-Spoof, PCI-DSS v4.0 CDE/POS Segmentation, Firmware PSIRT/KEV & Secure Boot)."""
from app.p4.fw_enterprise_netflow_ipfix_sflow_telemetry_visibility_retention_auditor import audit_netflow_ipfix_vpc_flow, render_markdown as md_flow
from app.p4.fw_enterprise_gre_ipip_vxlan_tunnel_encapsulation_spoofing_mtu_auditor import audit_tunnel_gre_ipip_vxlan_guard, render_markdown as md_tun
from app.p4.fw_enterprise_branch_pos_pci_cde_cardholder_network_segmentation_auditor import audit_pci_cde_pos_segmentation, render_markdown as md_pci
from app.p4.fw_enterprise_network_device_firmware_sbom_psirt_cve_lifecycle_auditor import audit_net_device_firmware_psirt, render_markdown as md_fw


def test_netflow_ipfix_vpc_flow_auditor():
    rep = audit_netflow_ipfix_vpc_flow()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise NetFlow v9 / IPFIX / sFlow / VPC Flow-Log Visibility & Retention Audit" in md_flow(rep)


def test_tunnel_gre_ipip_vxlan_guard_auditor():
    rep = audit_tunnel_gre_ipip_vxlan_guard()
    assert rep["total_boundaries"] == 2
    assert rep["critical_boundaries"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Edge GRE / IP-in-IP / GENEVE / VXLAN Anti-Spoofing & IPsec Audit" in md_tun(rep)


def test_pci_cde_pos_segmentation_auditor():
    rep = audit_pci_cde_pos_segmentation()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Retail / Branch POS & PCI-DSS v4.0 CDE Network Segmentation Audit" in md_pci(rep)


def test_net_device_firmware_psirt_auditor():
    rep = audit_net_device_firmware_psirt()
    assert rep["total_fleets"] == 2
    assert rep["critical_fleets"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Firewall & Network OS Firmware PSIRT / KEV SLA & Secure-Boot Audit" in md_fw(rep)

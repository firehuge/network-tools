"""Unit tests for v10.1.0 Firewall Suite (Win Lateral SMB/RDP, Cloud PrivateLink/VPC-SC, SD-WAN DIA/SSE, PCI CDE/HSM)."""
from app.p4.fw_rdp_winrm_smb_lateral_movement_perimeter_auditor import audit_win_lateral_perimeter, render_markdown as md_lat
from app.p4.fw_cloud_serverless_api_waf_egress_private_link_auditor import audit_cloud_privatelink_perimeter, render_markdown as md_pl
from app.p4.fw_branch_sdwan_direct_internet_breakout_sse_auditor import audit_sdwan_dia_sse, render_markdown as md_dia
from app.p4.fw_hardware_hsm_payment_switch_pci_cde_segmentation_auditor import audit_pci_cde_hsm_segmentation, render_markdown as md_pci


def test_win_lateral_perimeter_auditor():
    rep = audit_win_lateral_perimeter()
    assert rep["total_segments"] == 2
    assert rep["critical_segments"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Windows East-West Lateral Movement (SMB / RDP / WinRM) Perimeter Audit" in md_lat(rep)


def test_cloud_privatelink_perimeter_auditor():
    rep = audit_cloud_privatelink_perimeter()
    assert rep["total_perimeters"] == 2
    assert rep["critical_perimeters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Cloud PrivateLink, Private Endpoints & VPC Service Controls Audit" in md_pl(rep)


def test_sdwan_dia_sse_auditor():
    rep = audit_sdwan_dia_sse()
    assert rep["total_sites"] == 2
    assert rep["critical_sites"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# SD-WAN Direct Internet Breakout (DIA) & SSE/SWG Inspection Audit" in md_dia(rep)


def test_pci_cde_hsm_segmentation_auditor():
    rep = audit_pci_cde_hsm_segmentation()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Payment HSM & PCI-DSS CDE Network Segmentation Audit" in md_pci(rep)

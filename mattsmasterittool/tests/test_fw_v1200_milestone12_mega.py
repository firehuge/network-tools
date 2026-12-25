"""Unit tests for v12.0.0 Milestone Mega-Suite (FW Rulebase Hygiene, Multi-Cloud Transit Hub E-W, OT Purdue Data Diode, DDI/IPAM/DHCP Guard)."""
from app.p4.fw_enterprise_firewall_rule_shadow_unused_bloat_hygiene_auditor import audit_fw_rulebase_hygiene, render_markdown as md_hyg
from app.p4.fw_enterprise_multicloud_transit_hub_inspection_east_west_auditor import audit_multicloud_transit_hub, render_markdown as md_hub
from app.p4.fw_enterprise_ot_ics_purdue_data_diode_unidirectional_gw_auditor import audit_ot_purdue_data_diode, render_markdown as md_ot
from app.p4.fw_enterprise_dhcp_ipam_ddi_rogue_lease_exhaustion_auditor import audit_ddi_ipam_dhcp_resilience, render_markdown as md_ddi


def test_fw_rulebase_hygiene_auditor():
    rep = audit_fw_rulebase_hygiene()
    assert rep["total_packages"] == 2
    assert rep["critical_packages"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Firewall Rulebase Hygiene (Shadowed, Unused 90d+ & Recertification) Audit" in md_hyg(rep)


def test_multicloud_transit_hub_auditor():
    rep = audit_multicloud_transit_hub()
    assert rep["total_hubs"] == 2
    assert rep["critical_hubs"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Multi-Cloud Transit Hub (TGW / vWAN / NCC) East-West Inspection Audit" in md_hub(rep)


def test_ot_purdue_data_diode_auditor():
    rep = audit_ot_purdue_data_diode()
    assert rep["total_boundaries"] == 2
    assert rep["critical_boundaries"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise OT/ICS Purdue Level 3.5 Data-Diode & Unidirectional Gateway Audit" in md_ot(rep)


def test_ddi_ipam_dhcp_resilience_auditor():
    rep = audit_ddi_ipam_dhcp_resilience()
    assert rep["total_grids"] == 2
    assert rep["critical_grids"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DDI / IPAM & DHCP Failover, Rogue-Lease & Exhaustion Audit" in md_ddi(rep)

"""Unit tests for v12.1.0 Firewall Suite (Regulated Enclave CDE/CUI Seg, SNMPv3/NETCONF/gNMI, Cloud PrivateLink Exfil, Edge BGP Max-Prefix/GTSM)."""
from app.p4.fw_enterprise_network_segmentation_pci_hipaa_cui_enclave_auditor import audit_regulated_enclave_segmentation, render_markdown as md_enc
from app.p4.fw_enterprise_snmpv3_netconf_restconf_gnmi_mgmt_plane_auditor import audit_mgmt_api_snmpv3_gnmi, render_markdown as md_mgmt
from app.p4.fw_enterprise_cloud_privatelink_vpc_endpoint_policy_exfil_auditor import audit_cloud_privatelink_exfil, render_markdown as md_pl
from app.p4.fw_enterprise_bgp_routing_security_max_prefix_gtsm_ttl_auditor import audit_edge_bgp_maxprefix_gtsm, render_markdown as md_bgp


def test_regulated_enclave_segmentation_auditor():
    rep = audit_regulated_enclave_segmentation()
    assert rep["total_enclaves"] == 2
    assert rep["critical_enclaves"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Regulated Enclave Segmentation (PCI CDE / HIPAA / CMMC CUI) Audit" in md_enc(rep)


def test_mgmt_api_snmpv3_gnmi_auditor():
    rep = audit_mgmt_api_snmpv3_gnmi()
    assert rep["total_tiers"] == 2
    assert rep["critical_tiers"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Telemetry & Management API (SNMPv3 / NETCONF / gNMI) Audit" in md_mgmt(rep)


def test_cloud_privatelink_exfil_auditor():
    rep = audit_cloud_privatelink_exfil()
    assert rep["total_vpcs"] == 2
    assert rep["critical_vpcs"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Cloud PrivateLink / VPC-Endpoint & Storage-Exfil Policy Audit" in md_pl(rep)


def test_edge_bgp_maxprefix_gtsm_auditor():
    rep = audit_edge_bgp_maxprefix_gtsm()
    assert rep["total_routers"] == 2
    assert rep["critical_routers"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Edge BGP Session Hardening (Max-Prefix, GTSM TTL & Bogon) Audit" in md_bgp(rep)

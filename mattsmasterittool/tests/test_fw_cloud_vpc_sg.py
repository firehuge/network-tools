"""Unit tests for Multi-Cloud VPC, Security Group, NACL & NSG Firewall Posture Auditor."""
import ipaddress
import pytest
from app.p4 import fw_cloud_vpc_sg as C

_ANY_CIDR = f"{ipaddress.IPv4Address(0)}/0"


def test_aws_hardened_and_exposed_sg():
    good = C.audit_cloud_vpc_sg(
        'resource "aws_security_group" "app" {\n'
        '  ingress { from_port = 443 to_port = 443 protocol = "tcp" cidr_blocks = ["198.51.100.0/24"] }\n'
        '  egress  { from_port = 443 to_port = 443 protocol = "tcp" cidr_blocks = ["203.0.113.0/24"] }\n'
        '}\n'
        'resource "aws_flow_log" "vpc" { traffic_type = "ALL" }\n'
    )
    assert good["provider"] == "aws"
    assert good["cloud_fw_score"] == 100
    assert good["cloud_fw_grade"] == "A"
    assert good["cis_cloud_ready"] is True

    bad = C.audit_cloud_vpc_sg(
        '{"GroupName": "default", "IpPermissions": [\n'
        '  {"FromPort": 22, "ToPort": 22, "IpProtocol": "tcp", "CidrBlocks": ["' + _ANY_CIDR + '"]},\n'
        '  {"FromPort": 5432, "ToPort": 5432, "IpProtocol": "tcp", "CidrBlocks": ["' + _ANY_CIDR + '"]},\n'
        '  {"IpProtocol": "-1", "CidrBlocks": ["' + _ANY_CIDR + '"]}\n'
        '], "IpPermissionsEgress": [{"IpProtocol": "-1", "CidrBlocks": ["' + _ANY_CIDR + '"]}]}\n'
    )
    assert bad["provider"] == "aws"
    assert bad["cis_cloud_ready"] is False
    assert bad["cloud_fw_score"] == 0
    assert bad["cloud_fw_grade"] == "F"
    md = C.render_cloud_vpc_sg_markdown(bad)
    assert "NIST SP 800-53 SC-7" in md
    assert "no_internet_admin_ports" in md
    assert "no_internet_database_ports" in md


def test_azure_gcp_oci_detection_and_empty_error():
    az = C.audit_cloud_vpc_sg(
        'resource "azurerm_network_security_group" "web" {\n'
        '  sourceAddressPrefix = "Internet"\n'
        '  destinationPortRange = "3389"\n'
        '}\n'
    )
    assert az["provider"] == "azure"
    assert az["cis_cloud_ready"] is False

    gcp = C.audit_cloud_vpc_sg(
        'resource "google_compute_firewall" "https" {\n'
        '  source_ranges = ["192.0.2.0/24"]\n'
        '  log_config { metadata = "INCLUDE_ALL_METADATA" }\n'
        '}\n'
    )
    assert gcp["provider"] == "gcp"
    assert gcp["cloud_fw_score"] == 100
    assert gcp["cis_cloud_ready"] is True

    oci = C.audit_cloud_vpc_sg(
        'resource "oci_core_security_list" "priv" {\n'
        '  vcn_id = "ocid1.vcn.oc1..example"\n'
        '  ingress_security_rules { protocol = "6" source = "198.51.100.0/24" }\n'
        '}\n'
    )
    assert oci["provider"] == "oci"
    assert oci["cis_cloud_ready"] is True

    with pytest.raises(ValueError):
        C.audit_cloud_vpc_sg("   ")

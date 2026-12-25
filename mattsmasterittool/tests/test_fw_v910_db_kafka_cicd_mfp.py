"""Unit tests for v9.1.0 Firewall Suite (DB Wire-TLS, Kafka mTLS, CI/CD Runner Egress, Print/MFP VLAN)."""
from app.p4.fw_database_wire_tls_private_subnet_auditor import audit_db_wire_tls_perimeter, render_markdown as md_db
from app.p4.fw_kafka_event_bus_mtls_network_isolation_auditor import audit_kafka_event_bus_mtls, render_markdown as md_kafka
from app.p4.fw_cicd_runner_ephemeral_egress_firewall_auditor import audit_cicd_runner_egress, render_markdown as md_cicd
from app.p4.fw_enterprise_print_mfp_iot_vlan_isolation_auditor import audit_print_mfp_vlan, render_markdown as md_mfp


def test_db_wire_tls_auditor():
    rep = audit_db_wire_tls_perimeter()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Database Wire-TLS & Private-Subnet Perimeter Audit" in md_db(rep)


def test_kafka_event_bus_mtls_auditor():
    rep = audit_kafka_event_bus_mtls()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Kafka & Event-Streaming Broker mTLS & Network Isolation Audit" in md_kafka(rep)


def test_cicd_runner_egress_auditor():
    rep = audit_cicd_runner_egress()
    assert rep["total_pools"] == 2
    assert rep["critical_pools"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# CI/CD Build Runner Egress Firewall & Supply-Chain Audit" in md_cicd(rep)


def test_print_mfp_vlan_auditor():
    rep = audit_print_mfp_vlan()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Print Server & MFP VLAN Isolation Audit" in md_mfp(rep)

"""Unit tests for v11.3.0 Firewall Suite (PQC ML-KEM TLS/IPsec, IIoT OPC-UA/MQTT DMZ, Cloud Egress Central FW, NPB/TAP/NDR Visibility)."""
from app.p4.fw_enterprise_post_quantum_tls_ipsec_mlkem_readiness_auditor import audit_pqc_mlkem_network_readiness, render_markdown as md_pqc
from app.p4.fw_enterprise_industrial_iiot_mqtt_opcua_broker_perimeter_auditor import audit_iiot_opcua_mqtt_dmz, render_markdown as md_iiot
from app.p4.fw_enterprise_cloud_egress_nat_gateway_fqdn_firewall_auditor import audit_cloud_egress_central_fw, render_markdown as md_cfw
from app.p4.fw_enterprise_network_packet_broker_ndr_tap_visibility_auditor import audit_npb_tap_ndr_visibility, render_markdown as md_ndr


def test_pqc_mlkem_network_readiness_auditor():
    rep = audit_pqc_mlkem_network_readiness()
    assert rep["total_perimeters"] == 2
    assert rep["critical_perimeters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Post-Quantum Cryptography (ML-KEM / Hybrid TLS 1.3 & IKEv2 PQC) Audit" in md_pqc(rep)


def test_iiot_opcua_mqtt_dmz_auditor():
    rep = audit_iiot_opcua_mqtt_dmz()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise IIoT / OT Broker Perimeter (OPC-UA / MQTT-TLS / Historian DMZ) Audit" in md_iiot(rep)


def test_cloud_egress_central_fw_auditor():
    rep = audit_cloud_egress_central_fw()
    assert rep["total_hubs"] == 2
    assert rep["critical_hubs"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Multi-Cloud Egress NAT & Centralized Inspection VPC Firewall Audit" in md_cfw(rep)


def test_npb_tap_ndr_visibility_auditor():
    rep = audit_npb_tap_ndr_visibility()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Packet Broker (NPB), Out-of-Band TAP & NDR Visibility Audit" in md_ndr(rep)

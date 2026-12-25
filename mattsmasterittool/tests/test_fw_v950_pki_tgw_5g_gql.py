"""Unit tests for v9.5.0+ Firewall Suite (PKI SCEP/EST/ACME, Cloud TGW/vWAN, Private 5G APN, GraphQL/gRPC Schema WAF)."""
from app.p4.fw_pki_scep_est_acme_enrollment_perimeter_auditor import audit_pki_enrollment_perimeter, render_markdown as md_pki
from app.p4.fw_cloud_transit_gateway_peering_inspection_auditor import audit_cloud_tgw_inspection, render_markdown as md_tgw
from app.p4.fw_industrial_5g_private_lte_apn_perimeter_auditor import audit_private_5g_apn_perimeter, render_markdown as md_5g
from app.p4.fw_api_graphql_grpc_schema_waf_enforcement_auditor import audit_graphql_grpc_schema_waf, render_markdown as md_gql


def test_pki_enrollment_perimeter_auditor():
    rep = audit_pki_enrollment_perimeter()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# PKI Auto-Enrollment (AD CS / SCEP / EST / ACME) Perimeter Audit" in md_pki(rep)


def test_cloud_tgw_inspection_auditor():
    rep = audit_cloud_tgw_inspection()
    assert rep["total_hubs"] == 2
    assert rep["critical_hubs"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Cloud Transit Gateway / Azure vWAN Hub-Spoke Inspection Audit" in md_tgw(rep)


def test_private_5g_apn_perimeter_auditor():
    rep = audit_private_5g_apn_perimeter()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Private 5G / CBRS / LTE APN Network Perimeter Audit" in md_5g(rep)


def test_graphql_grpc_schema_waf_auditor():
    rep = audit_graphql_grpc_schema_waf()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# GraphQL, gRPC & OpenAPI Schema-Enforced API Gateway WAF Audit" in md_gql(rep)

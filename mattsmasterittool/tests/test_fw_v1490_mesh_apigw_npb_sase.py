"""Unit tests for v14.9.0 Firewall Suite (Service Mesh Istio/SPIFFE mTLS, API Gateway OpenAPI/GraphQL/BOLA, NPB Gigamon TAP/TLS Decrypt, SASE/SSE ZTNA Connector/DLP)."""
from app.p4.fw_enterprise_service_mesh_istio_linkerd_mtls_spire_spiffe_ew_auditor import audit_service_mesh_istio_spiffe_mtls, render_markdown as md_mesh
from app.p4.fw_enterprise_api_gateway_graphql_grpc_bola_schema_waf_shield_auditor import audit_api_gw_openapi_graphql_bola, render_markdown as md_apigw
from app.p4.fw_enterprise_network_packet_broker_npb_tap_ssl_decrypt_mirror_auditor import audit_npb_gigamon_tap_tls_decrypt, render_markdown as md_npb
from app.p4.fw_enterprise_sase_sse_ztna_private_app_connector_posture_dlp_auditor import audit_sase_sse_ztna_connector_dlp, render_markdown as md_sase


def test_service_mesh_istio_spiffe_mtls_auditor():
    rep = audit_service_mesh_istio_spiffe_mtls()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Service Mesh (Istio / Linkerd / Cilium) Strict mTLS & SPIFFE Audit" in md_mesh(rep)


def test_api_gw_openapi_graphql_bola_auditor():
    rep = audit_api_gw_openapi_graphql_bola()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise API Gateway (Kong / Apigee / AWS API GW) Schema, GraphQL & BOLA Audit" in md_apigw(rep)


def test_npb_gigamon_tap_tls_decrypt_auditor():
    rep = audit_npb_gigamon_tap_tls_decrypt()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Network Packet Broker (Gigamon / Ixia) TAP & Inline TLS Decrypt Audit" in md_npb(rep)


def test_sase_sse_ztna_connector_dlp_auditor():
    rep = audit_sase_sse_ztna_connector_dlp()
    assert rep["total_tenants"] == 2
    assert rep["critical_tenants"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SASE / SSE ZTNA Private-App Connector, Posture & Inline DLP Audit" in md_sase(rep)

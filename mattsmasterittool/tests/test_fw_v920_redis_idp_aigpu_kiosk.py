"""Unit tests for v9.2.0 Firewall Suite (Redis/Memcached, IdP/RADIUS Proxy, AI GPU Egress, Retail Kiosk CDE)."""
from app.p4.fw_redis_memcached_cache_tls_auth_auditor import audit_cache_perimeter, render_markdown as md_cache
from app.p4.fw_idp_sso_federation_radius_proxy_auditor import audit_idp_sso_proxy, render_markdown as md_idp
from app.p4.fw_ai_inference_gpu_cluster_egress_isolation_auditor import audit_ai_gpu_cluster_egress, render_markdown as md_gpu
from app.p4.fw_branch_retail_kiosk_pos_pci_vlan_auditor import audit_kiosk_cde_vlan, render_markdown as md_kiosk


def test_cache_perimeter_auditor():
    rep = audit_cache_perimeter()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# In-Memory Cache (Redis/Valkey/Memcached) Network Perimeter Audit" in md_cache(rep)


def test_idp_sso_proxy_auditor():
    rep = audit_idp_sso_proxy()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# IdP SSO Federation & RADIUS Proxy Perimeter Audit" in md_idp(rep)


def test_ai_gpu_cluster_egress_auditor():
    rep = audit_ai_gpu_cluster_egress()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# AI/ML GPU Inference Cluster Network Isolation & Model-Exfil Audit" in md_gpu(rep)


def test_kiosk_cde_vlan_auditor():
    rep = audit_kiosk_cde_vlan()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Self-Service Kiosk, Signage & Cardholder CDE VLAN Audit" in md_kiosk(rep)

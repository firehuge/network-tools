"""Unit tests for v11.2.0 Firewall Suite (NTP/NTS/PTPv2, IPv6 Dual-Stack RA-Guard, K8s Service Mesh SPIFFE mTLS, SSL-VPN FIDO2 Hardening)."""
from app.p4.fw_enterprise_ntp_nts_ptp_time_sync_perimeter_auditor import audit_ntp_nts_ptp_perimeter, render_markdown as md_nts
from app.p4.fw_enterprise_ipv6_ndp_ra_guard_dhcpv6_dualstack_parity_auditor import audit_ipv6_dualstack_parity, render_markdown as md_v6
from app.p4.fw_enterprise_service_mesh_istio_cilium_spiffe_mtls_auditor import audit_k8s_service_mesh_mtls, render_markdown as md_mesh
from app.p4.fw_enterprise_ssl_vpn_portal_fido2_webauthn_zero_day_hardening_auditor import audit_sslvpn_fido2_hardening, render_markdown as md_vpn


def test_ntp_nts_ptp_perimeter_auditor():
    rep = audit_ntp_nts_ptp_perimeter()
    assert rep["total_domains"] == 2
    assert rep["critical_domains"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Stratum-1 NTP / NTS (RFC 8915) & PTPv2 Time-Sync Perimeter Audit" in md_nts(rep)


def test_ipv6_dualstack_parity_auditor():
    rep = audit_ipv6_dualstack_parity()
    assert rep["total_segments"] == 2
    assert rep["critical_segments"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise IPv6 Dual-Stack Firewall Parity, RA-Guard & DHCPv6-Guard Audit" in md_v6(rep)


def test_k8s_service_mesh_mtls_auditor():
    rep = audit_k8s_service_mesh_mtls()
    assert rep["total_clusters"] == 2
    assert rep["critical_clusters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Kubernetes Service Mesh (Istio / Cilium / Linkerd) SPIFFE mTLS Audit" in md_mesh(rep)


def test_sslvpn_fido2_hardening_auditor():
    rep = audit_sslvpn_fido2_hardening()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise SSL-VPN / Remote Access Gateway Zero-Day & FIDO2 Hardening Audit" in md_vpn(rep)

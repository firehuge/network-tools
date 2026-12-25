"""Unit tests for v9.6.0 Firewall Suite (SAN/NVMe-oF Storage, Webhook SSRF, JA4+/ECH/QUIC, DR GSLB/BGP)."""
from app.p4.fw_san_iscsi_nvmeof_storage_fabric_auditor import audit_storage_fabric_isolation, render_markdown as md_san
from app.p4.fw_webhook_callback_egress_ssrf_signing_auditor import audit_webhook_egress_ssrf, render_markdown as md_whk
from app.p4.fw_tls_ech_esni_ja4_encrypted_traffic_auditor import audit_ja4_encrypted_traffic, render_markdown as md_ja4
from app.p4.fw_disaster_recovery_gslb_anycast_bgp_failover_auditor import audit_dr_gslb_bgp_failover, render_markdown as md_gslb


def test_storage_fabric_isolation_auditor():
    rep = audit_storage_fabric_isolation()
    assert rep["total_fabrics"] == 2
    assert rep["critical_fabrics"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Storage Fabric (SAN / iSCSI / NVMe-oF) Network Audit" in md_san(rep)


def test_webhook_egress_ssrf_auditor():
    rep = audit_webhook_egress_ssrf()
    assert rep["total_gateways"] == 2
    assert rep["critical_gateways"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Outbound Webhook & SaaS Callback Egress SSRF/Signing Audit" in md_whk(rep)


def test_ja4_encrypted_traffic_auditor():
    rep = audit_ja4_encrypted_traffic()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Encrypted Traffic Analytics (JA4+, ECH/DoH & QUIC) Audit" in md_ja4(rep)


def test_dr_gslb_bgp_failover_auditor():
    rep = audit_dr_gslb_bgp_failover()
    assert rep["total_pairs"] == 2
    assert rep["critical_pairs"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise DR Failover (GSLB, Anycast DNS & BGP) Resilience Audit" in md_gslb(rep)

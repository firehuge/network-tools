"""Unit tests for v12.8.0 Firewall Suite (Post-Quantum ML-KEM/IKEv2 PPK, MACsec 802.1AE MKA, Smart-Building BMS/BACnet Isolation, CDN Origin mTLS & Cache-Poison)."""
from app.p4.fw_enterprise_post_quantum_tls_mlkem_hybrid_vpn_readiness_auditor import audit_pqc_mlkem_tls_ikev2, render_markdown as md_pqc
from app.p4.fw_enterprise_macsec_8021ae_l2_link_encryption_mka_cak_rotation_auditor import audit_macsec_8021ae_mka, render_markdown as md_mac
from app.p4.fw_enterprise_smart_building_bms_bacnet_iot_network_isolation_auditor import audit_bms_bacnet_physical_iso, render_markdown as md_bms
from app.p4.fw_enterprise_cdn_origin_shield_mtls_ip_lockdown_cache_poison_auditor import audit_cdn_origin_mtls_poison, render_markdown as md_cdn


def test_pqc_mlkem_tls_ikev2_auditor():
    rep = audit_pqc_mlkem_tls_ikev2()
    assert rep["total_perimeters"] == 2
    assert rep["critical_perimeters"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Post-Quantum (ML-KEM-768 Hybrid TLS 1.3 & IKEv2 PPK) Readiness Audit" in md_pqc(rep)


def test_macsec_8021ae_mka_auditor():
    rep = audit_macsec_8021ae_mka()
    assert rep["total_trunks"] == 2
    assert rep["critical_trunks"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise MACsec (IEEE 802.1AE) L2 Link Encryption & MKA CAK-Rotation Audit" in md_mac(rep)


def test_bms_bacnet_physical_iso_auditor():
    rep = audit_bms_bacnet_physical_iso()
    assert rep["total_zones"] == 2
    assert rep["critical_zones"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise Smart-Building BMS (BACnet/HVAC, Cameras & Badge) Isolation Audit" in md_bms(rep)


def test_cdn_origin_mtls_poison_auditor():
    rep = audit_cdn_origin_mtls_poison()
    assert rep["total_properties"] == 2
    assert rep["critical_properties"] == 1
    assert rep["items"][0]["grade"] == "A"
    assert rep["items"][1]["grade"] == "F"
    assert "# Enterprise CDN Origin-Shield mTLS, Direct-Origin IP Lockdown & Cache-Poisoning Audit" in md_cdn(rep)

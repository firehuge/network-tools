"""Unit tests for Post-Quantum Cryptography (PQC) Hybrid TLS 1.3 & IKEv2 PPK Auditor."""
import pytest
from app.p4 import fw_post_quantum_tls_vpn as PQC


def test_pqc_hardened_and_weak():
    good = PQC.audit_post_quantum_tls_vpn(
        "ssl_protocols TLSv1.3;\n"
        "ssl_ecdh_curve X25519MLKEM768:secp384r1;\n"
        "ssl_ciphers AES-256-GCM:SHA-384;\n"
        "crypto ikev2 ppk required rfc-8784 pfs-group20\n"
        "acme cbom automated-cert-rotation\n"
        "logging host 203.0.113.50 syslog siem tls-handshake-log\n"
    )
    assert good["vendor"] == "nginx_envoy_edge"
    assert good["pqc_cnsa_score"] == 100
    assert good["pqc_cnsa_grade"] == "A"
    assert good["cnsa_20_ready"] is True

    bad = PQC.audit_post_quantum_tls_vpn("tlsv1.0 rsa-1024 sha1 3des\n")
    assert bad["cnsa_20_ready"] is False
    assert bad["pqc_cnsa_score"] == 0
    assert bad["pqc_cnsa_grade"] == "F"
    md = PQC.render_post_quantum_tls_vpn_markdown(bad)
    assert "CNSA 2.0" in md
    assert "hybrid_ml_kem_tls13_key_exchange" in md


def test_pqc_empty_raises():
    with pytest.raises(ValueError):
        PQC.audit_post_quantum_tls_vpn(" ")

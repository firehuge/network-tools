"""Unit tests for Post-Quantum (PQC) Hybrid TLS & IPsec Perimeter Readiness Auditor."""
from __future__ import annotations

from app.p4.fw_pqc_hybrid_tls_ipsec_readiness import (
    audit_pqc_hybrid_tls_ipsec_readiness,
    render_pqc_perimeter_markdown,
)


def test_pqc_perimeter_hardened_and_weak():
    hardened = """
    strongswan ikev2
    x25519mlkem768 fips-203
    rfc9370 ikev2-ppk ppk-required
    aes-256-gcm sha384 cnsa-2.0
    cbom acme-auto-rotate ml-dsa
    syslog siem
    """
    res_good = audit_pqc_hybrid_tls_ipsec_readiness(hardened)
    assert res_good["score"] == 100
    assert res_good["pqc_ready"] is True
    assert res_good["vendor_detected"] == "strongswan_ipsec"

    weak = """
    tlsv1.0
    rsa-key-exchange
    """
    res_bad = audit_pqc_hybrid_tls_ipsec_readiness(weak)
    assert res_bad["score"] < 40
    assert {"PQCR-001", "PQCR-002", "PQCR-003"} <= {f["id"] for f in res_bad["findings"]}
    assert "PQCR-001" in render_pqc_perimeter_markdown(res_bad)

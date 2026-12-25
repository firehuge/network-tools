"""Unit tests for Firewall & ADC TLS Certificate Revocation (OCSP Stapling / CRL) Auditor."""
from __future__ import annotations

from app.p4.fw_tls_revocation_ocsp_crl_security import (
    audit_tls_revocation_ocsp_crl,
    render_tls_revocation_markdown,
)


def test_tls_revocation_ocsp_crl_hardened_and_weak():
    hardened = """
    ltm profile client-ssl PROD-VIP-SSL
     ocsp-stapling enabled
     use-ocsp yes
     crl-file /Common/ent-ca.crl
     verify required pinned-ca ENT-ROOT
     syslog revocation-log siem
    """
    res_good = audit_tls_revocation_ocsp_crl(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["revocation_hardened"] is True
    assert res_good["vendor_detected"] == "f5_bigip"
    assert res_good["findings_count"] == 0

    weak = """
    crypto pki trustpoint LEGACY-CA
     revocation-check none
     allow-expired
     fail-open
    """
    res_bad = audit_tls_revocation_ocsp_crl(weak)
    assert res_bad["score"] < 40
    assert res_bad["revocation_hardened"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"OCSP-001", "OCSP-002", "OCSP-003", "OCSP-004"} <= ids

    md = render_tls_revocation_markdown(res_bad)
    assert "TLS Certificate Revocation" in md
    assert "OCSP-001" in md

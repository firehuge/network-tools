"""Unit tests for Network PKI, Certificate Lifecycle & PQC Readiness Auditor."""
import pytest
from app.p4 import fw_pki_cert_lifecycle as PKI


def test_pki_hardened_and_selfsigned_sha1():
    good = PKI.audit_pki_cert_lifecycle(
        "# PAN-OS SSL-TLS-Service-Profile & PKI Lifecycle\n"
        "set shared certificate-profile CORP-PKI use-ocsp yes\n"
        "acme auto-renew letsencrypt renew-before 30 days\n"
        "trusted-ca enterprise-ca root-ca intermediate-ca\n"
        "key-type ecdsa secp384r1 sha384\n"
        "min-version tlsv1.3 x25519mlkem768\n"
    )
    assert good["vendor"] == "panos"
    assert good["pki_score"] == 100
    assert good["pki_grade"] == "A"
    assert good["cert_automation_ready"] is True

    bad = PKI.audit_pki_cert_lifecycle(
        "self-signed factory-cert rsa-1024 sha1\n"
    )
    assert bad["cert_automation_ready"] is False
    assert bad["pki_score"] == 0
    assert bad["pki_grade"] == "F"
    md = PKI.render_pki_cert_lifecycle_markdown(bad)
    assert "CNSA 2.0" in md
    assert "automated_cert_enrollment_acme_est" in md


def test_pki_empty_raises():
    with pytest.raises(ValueError):
        PKI.audit_pki_cert_lifecycle(" ")

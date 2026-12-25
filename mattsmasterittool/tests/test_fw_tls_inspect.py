"""Unit tests for Multi-Vendor Firewall TLS/SSL Inspection & Cipher Compliance Auditor."""
from app.p4 import fw_tls_inspect as T


def test_tls_inspect_hardened_and_weak():
    good = T.audit_tls_inspect(
        "set profiles decryption strict ssl-forward-proxy block-expired-certificate yes block-untrusted-issuer yes\n"
        "set profiles decryption strict ssl-protocol-settings min-version tls1-2\n"
        "set rulebase decryption rules bypass-hipaa category health-and-medicine action no-decrypt"
    )
    assert good["vendor"] == "panos" and good["tls_inspect_score"] == 100 and good["nist_800_52_ready"] is True

    bad = T.audit_tls_inspect("set min-version tls1-0\nset enc-algo-rc4 yes\nset enc-algo-3des yes")
    assert bad["nist_800_52_ready"] is False and bad["tls_inspect_score"] < 30
    md = T.render_tls_inspect_markdown(bad)
    assert "NIST SP 800-52r2" in md and "no_weak_cipher_suites" in md

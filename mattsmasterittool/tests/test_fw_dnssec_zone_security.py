"""Unit tests for Authoritative DNS, DNSSEC & Zone-Transfer Security Auditor."""
import pytest
from app.p4 import fw_dnssec_zone_security as DNSSEC


def test_dnssec_hardened_and_open_axfr_resolver():
    good = DNSSEC.audit_dnssec_zone_security(
        "# BIND 9 named.conf hardened authoritative\n"
        "options {\n"
        "  version \"none\";\n"
        "  minimal-responses yes;\n"
        "  recursion no;\n"
        "  allow-transfer { key tsig-xfer-key; 198.51.100.20; };\n"
        "  dnssec-policy default;\n"
        "  inline-signing yes;\n"
        "  rate-limit { responses-per-second 10; };\n"
        "  dnstap { all; };\n"
        "};\n"
        "key tsig-xfer-key { algorithm hmac-sha256; };\n"
    )
    assert good["vendor"] == "bind9"
    assert good["dnssec_score"] == 100
    assert good["dnssec_grade"] == "A"
    assert good["nist_800_81_ready"] is True

    bad = DNSSEC.audit_dnssec_zone_security(
        "options {\n"
        "  allow-transfer { any; };\n"
        "  allow-recursion { any; };\n"
        "  dnssec-enable no;\n"
        "};\n"
    )
    assert bad["nist_800_81_ready"] is False
    assert bad["dnssec_score"] == 0
    assert bad["dnssec_grade"] == "F"
    md = DNSSEC.render_dnssec_zone_security_markdown(bad)
    assert "NIST SP 800-81-2" in md
    assert "axfr_ixfr_restricted_with_tsig" in md


def test_dnssec_empty_raises():
    with pytest.raises(ValueError):
        DNSSEC.audit_dnssec_zone_security(" ")

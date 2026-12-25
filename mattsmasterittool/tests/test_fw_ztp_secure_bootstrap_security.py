"""Unit tests for Zero-Touch Provisioning (ZTP / SZTP) & Secure Device Bootstrap Auditor."""
from __future__ import annotations

from app.p4.fw_ztp_secure_bootstrap_security import (
    audit_ztp_secure_bootstrap,
    render_ztp_bootstrap_markdown,
)


def test_ztp_secure_bootstrap_hardened_and_weak():
    hardened = """
    pnp profile sztp-prod
     transport https://sztp.example.com:8443/restconf
     trustpoint ENT-ROOT-CA
     ownership-voucher cms-signature sha256 image-verify
     idevid 802.1ar sudi device-cert
     quarantine-vlan 999 nac-onboarding
     zerotouch disable one-shot-bootstrap
     syslog audit-log enrollment-log
    """
    res_good = audit_ztp_secure_bootstrap(hardened)
    assert res_good["score"] == 100
    assert res_good["grade"] == "A"
    assert res_good["sztp_ready"] is True
    assert res_good["vendor_detected"] == "cisco_iosxe_pnp"
    assert res_good["findings_count"] == 0

    weak = """
    option 66 tftp://192.0.2.10/boot.cfg
    transport http
    no tls-verify
    no image-verify
    username admin password 0 cisco
    """
    res_bad = audit_ztp_secure_bootstrap(weak)
    assert res_bad["score"] < 40
    assert res_bad["sztp_ready"] is False
    ids = {f["id"] for f in res_bad["findings"]}
    assert {"ZTP-001", "ZTP-002", "ZTP-003", "ZTP-004", "ZTP-005"} <= ids

    md = render_ztp_bootstrap_markdown(res_bad)
    assert "Zero-Touch Provisioning (ZTP / SZTP)" in md
    assert "ZTP-001" in md

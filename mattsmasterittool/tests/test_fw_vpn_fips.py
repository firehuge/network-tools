"""Unit tests for Multi-Vendor IPsec / IKEv2 VPN & FIPS 140-3 Cryptography Auditor."""
from app.p4 import fw_vpn_fips as V


def test_vpn_fips_clean_and_weak_profiles():
    clean = V.audit_vpn_fips(
        "set network ike crypto-profiles ike-crypto-profiles FIPS-P1 encryption aes-256-gcm hash sha384 dh-group group20\n"
        "set network ike crypto-profiles ipsec-crypto-profiles FIPS-P2 esp encryption aes-256-gcm dh-group group20"
    )
    assert clean["vendor"] == "panos" and clean["fips_score"] == 100 and clean["fips_140_3_ready"] is True
    assert clean["findings"] == []

    weak = V.audit_vpn_fips(
        "config vpn ipsec phase1-interface\n"
        "  edit legacy-vpn\n"
        "    set ike-version 1\n"
        "    set proposal 3des-sha1\n"
        "    set dhgrp 2\n"
        "    set pfs disable\n"
        "  next\nend"
    )
    assert weak["vendor"] == "fortigate" and weak["fips_140_3_ready"] is False and weak["fips_score"] < 40
    fids = {f["finding_id"] for f in weak["findings"]}
    assert {"ikev1_deprecated", "weak_cipher_des", "weak_hash_md5_sha1", "weak_dh_group", "pfs_disabled"}.issubset(fids)
    md = V.render_vpn_fips_markdown(weak)
    assert "NIST SP 800-77 Rev 1" in md and "weak_cipher_des" in md

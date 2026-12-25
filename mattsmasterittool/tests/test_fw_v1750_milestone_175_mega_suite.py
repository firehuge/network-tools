"""Tests for v1750 Firewall Milestone 175 Mega-Suite (FWV73A-FWV73D)."""
from __future__ import annotations

from app.p4 import (
    fw_enterprise_confidential_compute_enclave_attested_tls_fw_auditor as fw73a,
    fw_enterprise_hybrid_ad_dns_split_horizon_tsig_axfr_fw_auditor as fw73b,
    fw_enterprise_mainframe_zsystems_tn3270e_attls_osa_fw_auditor as fw73c,
    fw_enterprise_npb_span_erspan_tap_mirror_integrity_fw_auditor as fw73d,
)


def test_fw73a_confidential_enclave_pass_and_fail():
    ok = fw73a.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "Confidential Computing" in fw73a.render_markdown(ok)

    bad = fw73a.evaluate_targets([{
        "name": "tdx-inference-node-02",
        "platform": "intel-tdx",
        "cidr": "198.51.100.42/32",
        "ra_tls_attestation_verified": False,
        "vsock_host_bridge_isolated": False,
        "kms_key_release_pinned": False,
        "fips_140_3_cipher_suite": True,
        "attestation_nonce_freshness": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw73b_hybrid_ad_dns_tsig_axfr_pass_and_fail():
    ok = fw73b.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "AXFR" in fw73b.render_markdown(ok)

    bad = fw73b.evaluate_targets([{
        "name": "legacy-branch.example.net",
        "platform": "bind9-split-horizon",
        "cidr": "203.0.113.53/32",
        "axfr_ixfr_blocked_untrusted": False,
        "tsig_hmac_sha256_enforced": False,
        "ad_gss_tsig_secure_updates": False,
        "split_horizon_leak_prevented": True,
        "dns_scavenging_and_rpz_active": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw73c_mainframe_tn3270e_attls_pass_and_fail():
    ok = fw73c.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "TN3270E" in fw73c.render_markdown(ok)

    bad = fw73c.evaluate_targets([{
        "name": "zos-legacy-lpar-02",
        "platform": "ibm-z15-zos",
        "cidr": "198.51.100.190/32",
        "tn3270e_attls_mtls_enforced": False,
        "cleartext_ftp_nje_jes_blocked": False,
        "enterprise_extender_ipsec_wrapped": False,
        "osa_express_lpar_vlan_isolated": False,
        "smf_119_firewall_siem_streamed": True,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw73d_npb_span_erspan_tap_pass_and_fail():
    ok = fw73d.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "ERSPAN" in fw73d.render_markdown(ok)

    bad = fw73d.evaluate_targets([{
        "name": "dc2-unmanaged-span-switch",
        "platform": "erspan-type2",
        "cidr": "203.0.113.210/32",
        "unidirectional_tap_enforced": False,
        "erspan_vxlan_acl_isolated": False,
        "npb_tls_decrypt_key_governance": False,
        "drop_rate_and_blindspot_sla": False,
        "pii_pci_payload_masking": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 0

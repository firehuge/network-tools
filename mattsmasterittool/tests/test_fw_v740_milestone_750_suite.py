"""Unit tests for DDoS Scrubbing, DNS Security, and Network Compliance Evidence Packager."""
from __future__ import annotations

from app.p4.fw_ddos_rate_limit_scrubbing_auditor import audit_ddos_scrubbing, render_ddos_scrubbing_markdown
from app.p4.fw_dns_security_dnssec_rpz_auditor import audit_dns_security, render_dns_security_markdown
from app.p4.fw_net_compliance_evidence_packager import generate_network_evidence_package, render_evidence_package_markdown


def test_ddos_scrubbing_flags_missing_syn_and_capacity():
    res = audit_ddos_scrubbing([
        {"name": "edge-east", "syn_cookies_enabled": False, "udp_amp_rate_limit": False, "bgp_flowspec_or_rtbh": False, "scrubbing_provider": "", "capacity_gbps": 5, "peak_baseline_gbps": 4},
    ])
    assert res["ddos_ready"] is False
    assert res["missing_syn_protection"] == 1
    assert "edge-east" in render_ddos_scrubbing_markdown(res)


def test_dns_security_flags_open_recursion_and_missing_dnssec():
    res = audit_dns_security([
        {"name": "dns-dmz-1", "dnssec_validation": False, "rpz_threat_feeds": False, "open_recursion_blocked": False, "zone_transfer_tsig_restricted": False, "query_logging_siem": False, "qname_minimization": False},
    ])
    assert res["dns_hardened"] is False
    assert res["open_recursion_exposed"] == 1
    assert "dns-dmz-1" in render_dns_security_markdown(res)


def test_evidence_packager_emits_deterministic_sha256():
    p1 = generate_network_evidence_package("set deviceconfig system hostname fw-prod\n", "fw-prod", "CMMC-2.0-L2")
    p2 = generate_network_evidence_package("set deviceconfig system hostname fw-prod\n", "fw-prod", "CMMC-2.0-L2")
    assert p1["manifest_sha256"] == p2["manifest_sha256"]
    assert len(p1["manifest_sha256"]) == 64
    assert p1["domains_attested"] == 100
    assert "CMMC-2.0-L2" in render_evidence_package_markdown(p1)

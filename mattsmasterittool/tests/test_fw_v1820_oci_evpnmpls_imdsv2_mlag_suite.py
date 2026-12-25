"""Tests for v1820 Firewall OCI/EVPN-MPLS/IMDSv2/MLAG Suite (FWV77A-FWV77D)."""
from __future__ import annotations

from app.p4 import (
    fw_enterprise_oci_registry_airgap_proxy_artifact_fw_auditor as fw77a,
    fw_enterprise_evpn_mpls_esi_multihoming_rfc7432_fw_auditor as fw77b,
    fw_enterprise_serverless_vpc_egress_privatelink_imdsv2_fw_auditor as fw77c,
    fw_enterprise_dc_mlag_vpc_peer_link_split_brain_fw_auditor as fw77d,
)


def test_fw77a_oci_registry_airgap_pass_and_fail():
    ok = fw77a.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "OCI" in fw77a.render_markdown(ok)

    bad = fw77a.evaluate_targets([{
        "name": "open-cluster-pull-02",
        "platform": "public-dockerhub-direct",
        "cidr": "198.51.100.171/32",
        "public_registry_egress_blocked": False,
        "registry_mtls_and_digest_pinned": False,
        "airgap_mirror_cve_gate_active": False,
        "registry_ssrf_metadata_blocked": False,
        "unapproved_pull_siem_streamed": True,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw77b_evpn_mpls_esi_pass_and_fail():
    ok = fw77b.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "RFC 7432" in fw77b.render_markdown(ok)

    bad = fw77b.evaluate_targets([{
        "name": "legacy-pe02-evpn",
        "platform": "unhardened-mpls-pe",
        "cidr": "203.0.113.172/32",
        "esi_split_horizon_label_enforced": False,
        "mac_mobility_dampening_active": False,
        "mpls_label_spoof_ingress_blocked": False,
        "rt_vrf_cross_tenant_leak_audited": True,
        "df_election_flap_siem_streamed": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15


def test_fw77c_serverless_vpc_imdsv2_pass_and_fail():
    ok = fw77c.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "IMDSv2" in fw77c.render_markdown(ok)

    bad = fw77c.evaluate_targets([{
        "name": "open-nat-func-vpc-02",
        "platform": "public-nat-lambda",
        "cidr": "198.51.100.173/32",
        "vpc_egress_fw_inspected_no_open_nat": False,
        "imdsv2_and_metadata_ssrf_blocked": False,
        "privatelink_secrets_db_pinned": False,
        "per_function_least_priv_sg": False,
        "vpc_flow_and_dns_logs_siem": False,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 0


def test_fw77d_dc_mlag_vpc_pass_and_fail():
    ok = fw77d.evaluate_targets()
    assert ok["overall_status"] == "PASS"
    assert ok["average_score"] == 100
    assert "MLAG" in fw77d.render_markdown(ok)

    bad = fw77d.evaluate_targets([{
        "name": "dc2-inband-keepalive-vpc-02",
        "platform": "nxos-inband-keepalive",
        "cidr": "203.0.113.174/32",
        "dedicated_oob_keepalive_vrf": False,
        "dual_active_split_brain_protected": False,
        "peer_gateway_and_arp_sync_active": False,
        "orphan_port_suspend_enforced": False,
        "mlag_consistency_alerts_siem": True,
    }])
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["average_score"] == 15

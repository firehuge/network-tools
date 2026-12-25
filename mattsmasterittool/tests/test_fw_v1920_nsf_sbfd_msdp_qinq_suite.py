"""Tests for FWV85A-D: OSPF/IS-IS GR NSF, S-BFD RFC 7880, MSDP Anycast-RP, and 802.1ad Q-in-Q Double-Tag auditors."""

import json
import pathlib

from app.p4 import (
    fw_enterprise_dot1ad_qinq_double_tag_vlan_hop_fw_auditor as qinq_mod,
    fw_enterprise_msdp_rfc3618_anycast_rp_sa_filter_fw_auditor as msdp_mod,
    fw_enterprise_ospf_isis_graceful_restart_nsf_helper_fw_auditor as nsf_mod,
    fw_enterprise_sbfd_rfc7880_discriminator_srte_liveness_fw_auditor as sbfd_mod,
)


def _assert_pass_and_fail(mod, bad_name: str, bad_cidr: str) -> None:
    res_pass = mod.evaluate_posture()
    assert res_pass["status"] == "PASS"
    assert res_pass["score"] == 100
    assert res_pass["findings"] == []

    payload_key = next(
        k for k in ("igp_routers", "sbfd_nodes", "msdp_rps", "qinq_switches")
        if k in mod.evaluate_posture.__code__.co_consts
    )
    res_fail = mod.evaluate_posture(
        {payload_key: [{"name": bad_name, "platform": "lab-test", "cidr": bad_cidr}]}
    )
    assert res_fail["status"] == "FAIL"
    assert res_fail["score"] == 0
    assert res_fail["critical_findings"] == 2
    assert len(res_fail["findings"]) == 5


def test_ospf_isis_graceful_restart_nsf_auditor():
    _assert_pass_and_fail(nsf_mod, "unbounded-gr-01", "192.0.2.250/32")


def test_sbfd_discriminator_srte_liveness_auditor():
    _assert_pass_and_fail(sbfd_mod, "open-sbfd-01", "198.51.100.251/32")


def test_msdp_anycast_rp_sa_filter_auditor():
    _assert_pass_and_fail(msdp_mod, "unfiltered-rp-01", "203.0.113.252/32")


def test_dot1ad_qinq_double_tag_vlan_auditor():
    _assert_pass_and_fail(qinq_mod, "unisolated-qinq-01", "192.0.2.253/32")


def test_openapi_registers_fwv85_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/ospf-isis-graceful-restart-nsf-sec/audit",
        "/api/v1/network/sbfd-discriminator-srte-liveness-sec/audit",
        "/api/v1/network/msdp-anycast-rp-sa-filter-sec/audit",
        "/api/v1/network/dot1ad-qinq-double-tag-vlan-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]

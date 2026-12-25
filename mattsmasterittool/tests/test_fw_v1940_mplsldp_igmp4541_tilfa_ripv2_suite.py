"""Tests for FWV87A-D: MPLS LDP RFC 5036, IGMP/MLD Snooping RFC 4541, TI-LFA IP-FRR, and RIPv2/RIPng Sunset auditors."""

import json
import pathlib

from app.p4 import (
    fw_enterprise_igmp_mld_snooping_rfc4541_mrouter_guard_fw_auditor as igmp_mod,
    fw_enterprise_mpls_ldp_rfc5036_targeted_session_auth_fw_auditor as ldp_mod,
    fw_enterprise_ripv2_rfc4822_ripng_legacy_sunset_auth_fw_auditor as rip_mod,
    fw_enterprise_ti_lfa_rfc5714_ip_frr_microloop_guard_fw_auditor as tilfa_mod,
)


def _assert_pass_and_fail(mod, bad_name: str, bad_cidr: str) -> None:
    res_pass = mod.evaluate_posture()
    assert res_pass["status"] == "PASS"
    assert res_pass["score"] == 100
    assert res_pass["findings"] == []

    payload_key = next(
        k for k in ("ldp_routers", "l2_switches", "frr_routers", "legacy_routers")
        if k in mod.evaluate_posture.__code__.co_consts
    )
    res_fail = mod.evaluate_posture(
        {payload_key: [{"name": bad_name, "platform": "lab-test", "cidr": bad_cidr}]}
    )
    assert res_fail["status"] == "FAIL"
    assert res_fail["score"] == 0
    assert res_fail["critical_findings"] == 2
    assert len(res_fail["findings"]) == 5


def test_mpls_ldp_targeted_session_auth_auditor():
    _assert_pass_and_fail(ldp_mod, "unauth-ldp-01", "192.0.2.187/32")


def test_igmp_mld_snooping_mrouter_guard_auditor():
    _assert_pass_and_fail(igmp_mod, "rogue-querier-01", "198.51.100.187/32")


def test_ti_lfa_ip_frr_microloop_guard_auditor():
    _assert_pass_and_fail(tilfa_mod, "loop-frr-01", "203.0.113.187/32")


def test_ripv2_ripng_legacy_sunset_auth_auditor():
    _assert_pass_and_fail(rip_mod, "cleartext-rip-01", "192.0.2.188/32")


def test_openapi_registers_fwv87_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/mpls-ldp-targeted-session-auth-sec/audit",
        "/api/v1/network/igmp-mld-snooping-mrouter-guard-sec/audit",
        "/api/v1/network/ti-lfa-ip-frr-microloop-guard-sec/audit",
        "/api/v1/network/ripv2-ripng-legacy-sunset-auth-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]

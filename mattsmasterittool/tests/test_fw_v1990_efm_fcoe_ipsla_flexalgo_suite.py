"""Tests for FWV91A-D (EFM 802.3ah Link OAM, FCoE/FIP Snooping, IP-SLA Responder Auth, SR Flex-Algo RFC 9350)."""

from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_efm_8023ah_link_oam_loopback_spoof_fw_auditor as efm_mod,
    fw_enterprise_fcoe_fip_t11_fcf_snooping_san_fw_auditor as fcoe_mod,
    fw_enterprise_ipsla_active_probe_responder_auth_fw_auditor as ipsla_mod,
    fw_enterprise_sr_flex_algo_rfc9350_affinity_bypass_fw_auditor as flex_mod,
)


def _assert_pass_and_fail(mod, fail_name: str, fail_cidr: str) -> None:
    res_ok = mod.evaluate_posture({})
    assert res_ok["status"] == "ok"
    assert res_ok["audited_count"] == 1
    assert res_ok["passing_count"] == 1
    assert res_ok["average_score"] == 100.0
    assert res_ok["findings"][0]["failed_controls"] == []

    res_bad = mod.evaluate_posture({"items": [{"name": fail_name, "cidr": fail_cidr}]})
    assert res_bad["status"] == "ok"
    assert res_bad["failing_count"] == 1
    assert res_bad["average_score"] == 0.0
    assert len(res_bad["findings"][0]["failed_controls"]) == 5


def test_efm_8023ah_link_oam_loopback_auditor():
    _assert_pass_and_fail(efm_mod, "open-loopback-uni-01", "192.0.2.232/32")


def test_fcoe_fip_t11_fcf_snooping_san_auditor():
    _assert_pass_and_fail(fcoe_mod, "rogue-fcf-01", "198.51.100.232/32")


def test_ipsla_active_probe_responder_auth_auditor():
    _assert_pass_and_fail(ipsla_mod, "unauth-sla-01", "203.0.113.232/32")


def test_sr_flex_algo_rfc9350_affinity_bypass_auditor():
    _assert_pass_and_fail(flex_mod, "unauth-fad-01", "192.0.2.233/32")


def test_openapi_registers_fwv91_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/efm-8023ah-link-oam-loopback-sec/audit",
        "/api/v1/network/fcoe-fip-t11-fcf-snooping-san-sec/audit",
        "/api/v1/network/ipsla-active-probe-responder-auth-sec/audit",
        "/api/v1/network/sr-flex-algo-rfc9350-affinity-bypass-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]

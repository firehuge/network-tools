"""Tests for FWV95A-D (OSPF-TE/IS-IS-TE RFC 3630/5305, DCCP/UDP-Lite, MVR/PIM Snooping, Mobile IPv4 RFC 5944)."""

from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_dccp_rfc4340_udplite_proto_bypass_fw_auditor as dccp_mod,
    fw_enterprise_mipv4_rfc5944_udp434_agent_sunset_fw_auditor as mip_mod,
    fw_enterprise_mvr_multicast_vlan_reg_pim_snoop_fw_auditor as mvr_mod,
    fw_enterprise_ospf_te_rfc3630_isis_te_opaque_tlv_fw_auditor as te_mod,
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


def test_ospf_te_rfc3630_isis_te_opaque_auditor():
    _assert_pass_and_fail(te_mod, "unauth-te-01", "192.0.2.10/32")


def test_dccp_rfc4340_udplite_proto_bypass_auditor():
    _assert_pass_and_fail(dccp_mod, "open-dccp-fw-01", "198.51.100.10/32")


def test_mvr_multicast_vlan_reg_pim_snoop_auditor():
    _assert_pass_and_fail(mvr_mod, "open-mvr-sw-01", "203.0.113.10/32")


def test_mipv4_rfc5944_udp434_agent_sunset_auditor():
    _assert_pass_and_fail(mip_mod, "legacy-mipv4-01", "192.0.2.11/32")


def test_openapi_registers_fwv95_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/ospf-te-rfc3630-isis-te-opaque-sec/audit",
        "/api/v1/network/dccp-rfc4340-udplite-proto-bypass-sec/audit",
        "/api/v1/network/mvr-multicast-vlan-reg-pim-snoop-sec/audit",
        "/api/v1/network/mipv4-rfc5944-udp434-agent-sunset-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]

"""Tests for MMIT v18.5.0-beta.1 Milestone Firewall Mega-Suite (FWV79A-FWV79D)."""
from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_synce_esmc_g8264_timing_plane_fw_auditor as synce_mod,
    fw_enterprise_mptcp_rfc8684_quic_0rtt_replay_fw_auditor as mptcp_mod,
    fw_enterprise_igp_isis_rfc5310_ospfv3_rfc7166_auth_fw_auditor as igp_mod,
    fw_enterprise_bgp_llgr_rfc9494_send_hold_dos_fw_auditor as llgr_mod,
)


def _assert_pass_and_fail(mod, name: str, cidr: str):
    ok = mod.evaluate_targets(None)
    assert ok["average_score"] == 100
    assert ok["overall_grade"] == "A"
    assert ok["overall_status"] == "PASS"
    assert ok["critical_findings"] == 0
    assert ok["high_findings"] == 0

    bad = mod.evaluate_targets([{"name": name, "platform": "test-lab", "cidr": cidr}])
    assert bad["average_score"] == 0
    assert bad["overall_grade"] == "F"
    assert bad["overall_status"] == "FAIL"
    assert bad["critical_findings"] == 2
    assert bad["high_findings"] == 2
    assert len(bad["rows"][0]["findings"]) == 5

    md = mod.render_markdown(bad)
    assert f"## Findings: {name}" in md
    assert "**[CRITICAL]**" in md


def test_synce_esmc_g8264_timing_auditor():
    _assert_pass_and_fail(synce_mod, "rogue-esmc-01", "192.0.2.195/32")


def test_mptcp_quic_0rtt_replay_auditor():
    _assert_pass_and_fail(mptcp_mod, "bypass-edge-01", "198.51.100.196/32")


def test_igp_isis_ospfv3_crypt_auth_auditor():
    _assert_pass_and_fail(igp_mod, "unauth-igp-01", "203.0.113.197/32")


def test_bgp_llgr_send_hold_dos_auditor():
    _assert_pass_and_fail(llgr_mod, "zombie-llgr-01", "192.0.2.198/32")


def test_openapi_registers_fwv79_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/synce-esmc-g8264-timing-sec/audit",
        "/api/v1/network/mptcp-quic-0rtt-replay-sec/audit",
        "/api/v1/network/igp-isis-ospfv3-crypt-auth-sec/audit",
        "/api/v1/network/bgp-llgr-send-hold-dos-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]

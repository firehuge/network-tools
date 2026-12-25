"""Tests for MMIT v18.7.0-beta.1 Firewall & Network Security Suite (FWV81A-FWV81D)."""
from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_getvpn_gdoi_rfc6407_group_ipsec_fw_auditor as getvpn_mod,
    fw_enterprise_l2tpv3_rfc3931_pseudowire_vccv_fw_auditor as l2tp_mod,
    fw_enterprise_icap_tls_rfc3507_wccp_dlp_proxy_fw_auditor as icap_mod,
    fw_enterprise_sctp_dtls_rfc6083_signaling_fw_auditor as sctp_mod,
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


def test_getvpn_gdoi_group_ipsec_auditor():
    _assert_pass_and_fail(getvpn_mod, "legacy-gdoi-01", "192.0.2.215/32")


def test_l2tpv3_pseudowire_vccv_auditor():
    _assert_pass_and_fail(l2tp_mod, "cleartext-pw-01", "198.51.100.216/32")


def test_icap_tls_wccp_dlp_proxy_auditor():
    _assert_pass_and_fail(icap_mod, "cleartext-icap-01", "203.0.113.217/32")


def test_sctp_dtls_signaling_fw_auditor():
    _assert_pass_and_fail(sctp_mod, "open-sctp-01", "192.0.2.218/32")


def test_openapi_registers_fwv81_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/getvpn-gdoi-group-ipsec-sec/audit",
        "/api/v1/network/l2tpv3-pseudowire-vccv-sec/audit",
        "/api/v1/network/icap-tls-wccp-dlp-proxy-sec/audit",
        "/api/v1/network/sctp-dtls-signaling-fw-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]

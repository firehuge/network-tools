"""Tests for MMIT v18.3.0-beta.1 Firewall & Network Security Suite (FWV78A-FWV78D)."""
from __future__ import annotations

import json
import pathlib

from app.p4 import (
    fw_enterprise_ct_log_sct_ocsp_staple_caa_fw_auditor as ct_mod,
    fw_enterprise_ipv6_only_464xlat_dns64_pref64_fw_auditor as xlat_mod,
    fw_enterprise_twamp_owamp_bfd_auth_rfc5880_fw_auditor as twamp_mod,
    fw_enterprise_rpki_rtr_rfc8210_aspa_bgp_fw_auditor as rpki_mod,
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


def test_ct_log_sct_ocsp_caa_auditor():
    _assert_pass_and_fail(ct_mod, "rogue-vip-01", "192.0.2.181/32")


def test_ipv6_only_464xlat_dns64_pref64_auditor():
    _assert_pass_and_fail(xlat_mod, "unfiltered-plat-01", "2001:db8:64:ff9b::/96")


def test_twamp_owamp_bfd_auth_auditor():
    _assert_pass_and_fail(twamp_mod, "unauth-reflector-01", "198.51.100.183/32")


def test_rpki_rtr_aspa_bgp_auditor():
    _assert_pass_and_fail(rpki_mod, "cleartext-rtr-01", "203.0.113.184/32")


def test_openapi_registers_fwv78_endpoints():
    spec_file = pathlib.Path("docs/api/openapi-v1.json")
    data = json.loads(spec_file.read_text(encoding="utf-8"))
    paths = data.get("paths", {})
    for slug in [
        "/api/v1/network/ct-log-sct-ocsp-caa-sec/audit",
        "/api/v1/network/ipv6-only-464xlat-dns64-pref64-sec/audit",
        "/api/v1/network/twamp-owamp-bfd-auth-sec/audit",
        "/api/v1/network/rpki-rtr-aspa-bgp-sec/audit",
    ]:
        assert slug in paths, f"Missing OpenAPI path: {slug}"
        assert "post" in paths[slug]

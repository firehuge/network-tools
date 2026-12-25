"""Tests for FWV132A-D: IPv4 IP Options RFC 7126, ICMPv4 Timestamp/AddrMask RFC 950, DHCPv4 Starvation RFC 2131, HTTP Web Cache Deception RFC 9111."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_ipv4_ip_options_rfc7126_lsrr_ssrr_fw_auditor as FWV132A
from app.p4 import fw_enterprise_icmpv4_timestamp_addrmask_rfc950_recon_fw_auditor as FWV132B
from app.p4 import fw_enterprise_dhcpv4_starvation_rfc2131_snooping_fw_auditor as FWV132C
from app.p4 import fw_enterprise_http_cache_deception_rfc9111_vary_waf_auditor as FWV132D


def test_fwv132_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_ipv4_ip_options_rfc7126_lsrr_ssrr_fw_auditor",
        "fw_enterprise_icmpv4_timestamp_addrmask_rfc950_recon_fw_auditor",
        "fw_enterprise_dhcpv4_starvation_rfc2131_snooping_fw_auditor",
        "fw_enterprise_http_cache_deception_rfc9111_vary_waf_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv132_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV132A, FWV132A.audit_ipv4_ip_options_rfc7126),
        (FWV132B, FWV132B.audit_icmpv4_timestamp_addrmask_rfc950),
        (FWV132C, FWV132C.audit_dhcpv4_starvation_rfc2131),
        (FWV132D, FWV132D.audit_http_cache_deception_rfc9111),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv132_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "ipv4-ip-options-rfc7126-sec",
        "icmpv4-timestamp-addrmask-rfc950-sec",
        "dhcpv4-starvation-rfc2131-sec",
        "http-cache-deception-rfc9111-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

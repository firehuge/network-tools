"""Tests for FWV129A-D: DNS Glue/Bailiwick RFC 9471, OSPFv3 IPsec RFC 4552, HTTP Range RFC 9110, IPv6 RA-Guard RFC 7113."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_dns_glue_bailiwick_rfc9471_poison_fw_auditor as FWV129A
from app.p4 import fw_enterprise_ospfv3_ipsec_rfc4552_auth_fw_auditor as FWV129B
from app.p4 import fw_enterprise_http_range_rfc9110_amp_waf_auditor as FWV129C
from app.p4 import fw_enterprise_ipv6_raguard_rfc7113_frag_bypass_fw_auditor as FWV129D


def test_fwv129_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_dns_glue_bailiwick_rfc9471_poison_fw_auditor",
        "fw_enterprise_ospfv3_ipsec_rfc4552_auth_fw_auditor",
        "fw_enterprise_http_range_rfc9110_amp_waf_auditor",
        "fw_enterprise_ipv6_raguard_rfc7113_frag_bypass_fw_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv129_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV129A, FWV129A.audit_dns_glue_bailiwick_rfc9471),
        (FWV129B, FWV129B.audit_ospfv3_ipsec_rfc4552),
        (FWV129C, FWV129C.audit_http_range_rfc9110_amp),
        (FWV129D, FWV129D.audit_ipv6_raguard_rfc7113),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv129_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "dns-glue-bailiwick-rfc9471-sec",
        "ospfv3-ipsec-rfc4552-sec",
        "http-range-rfc9110-amp-sec",
        "ipv6-raguard-rfc7113-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

"""Tests for FWV126A-D: HTTP Alt-Svc, PROXY Protocol v2, DNS NSID/CHAOS, DHCPv6 IA_PD."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_http_altsvc_rfc7838_origin_poison_fw_auditor as FWV126A
from app.p4 import fw_enterprise_haproxy_proxy_proto_v2_spoof_fw_auditor as FWV126B
from app.p4 import fw_enterprise_dns_nsid_rfc5001_chaos_scrub_fw_auditor as FWV126C
from app.p4 import fw_enterprise_dhcpv6_iapd_rfc8415_prefix_deleg_fw_auditor as FWV126D


def test_fwv126_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_http_altsvc_rfc7838_origin_poison_fw_auditor",
        "fw_enterprise_haproxy_proxy_proto_v2_spoof_fw_auditor",
        "fw_enterprise_dns_nsid_rfc5001_chaos_scrub_fw_auditor",
        "fw_enterprise_dhcpv6_iapd_rfc8415_prefix_deleg_fw_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv126_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV126A, FWV126A.audit_http_altsvc_rfc7838),
        (FWV126B, FWV126B.audit_haproxy_proxy_proto_v2),
        (FWV126C, FWV126C.audit_dns_nsid_rfc5001_chaos),
        (FWV126D, FWV126D.audit_dhcpv6_iapd_rfc8415),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv126_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "http-altsvc-rfc7838-sec",
        "haproxy-proxy-proto-v2-sec",
        "dns-nsid-rfc5001-chaos-sec",
        "dhcpv6-iapd-rfc8415-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

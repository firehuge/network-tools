"""Tests for FWV136A-D: NETCONF/NACM RFC 6242/8341, CoAP RFC 7252/7959, OAuth PKCE/Bearer RFC 7636/6750, HTTP Host RFC 9110."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_netconf_rfc6242_nacm_rfc8341_mgmt_fw_auditor as FWV136A
from app.p4 import fw_enterprise_coap_rfc7252_udp5683_amp_dtls_fw_auditor as FWV136B
from app.p4 import fw_enterprise_oauth_pkce_rfc7636_bearer_rfc6750_waf_auditor as FWV136C
from app.p4 import fw_enterprise_http_host_header_rfc9110_vhost_waf_auditor as FWV136D


def test_fwv136_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_netconf_rfc6242_nacm_rfc8341_mgmt_fw_auditor",
        "fw_enterprise_coap_rfc7252_udp5683_amp_dtls_fw_auditor",
        "fw_enterprise_oauth_pkce_rfc7636_bearer_rfc6750_waf_auditor",
        "fw_enterprise_http_host_header_rfc9110_vhost_waf_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv136_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV136A, FWV136A.audit_netconf_rfc6242_nacm_rfc8341),
        (FWV136B, FWV136B.audit_coap_rfc7252_udp5683_amp),
        (FWV136C, FWV136C.audit_oauth_pkce_rfc7636_bearer_rfc6750),
        (FWV136D, FWV136D.audit_http_host_header_rfc9110_vhost),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv136_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "netconf-rfc6242-nacm-rfc8341-sec",
        "coap-rfc7252-udp5683-amp-sec",
        "oauth-pkce-rfc7636-bearer-rfc6750-sec",
        "http-host-header-rfc9110-vhost-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

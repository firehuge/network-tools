"""Tests for FWV133A-D: CoPP RFC 6192, TCP ISN RFC 6528 / RFC 5961, IP Frag RFC 8900, HTTP CORS RFC 6454."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_copp_rfc6192_receive_acl_punt_fw_auditor as FWV133A
from app.p4 import fw_enterprise_tcp_isn_rfc6528_blind_reset_fw_auditor as FWV133B
from app.p4 import fw_enterprise_ip_frag_rfc8900_overlap_tiny_fw_auditor as FWV133C
from app.p4 import fw_enterprise_http_cors_rfc6454_preflight_waf_auditor as FWV133D


def test_fwv133_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_copp_rfc6192_receive_acl_punt_fw_auditor",
        "fw_enterprise_tcp_isn_rfc6528_blind_reset_fw_auditor",
        "fw_enterprise_ip_frag_rfc8900_overlap_tiny_fw_auditor",
        "fw_enterprise_http_cors_rfc6454_preflight_waf_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv133_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV133A, FWV133A.audit_copp_rfc6192_receive_acl),
        (FWV133B, FWV133B.audit_tcp_isn_rfc6528_blind_reset),
        (FWV133C, FWV133C.audit_ip_frag_rfc8900_overlap_tiny),
        (FWV133D, FWV133D.audit_http_cors_rfc6454_preflight),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv133_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "copp-rfc6192-receive-acl-sec",
        "tcp-isn-rfc6528-blind-reset-sec",
        "ip-frag-rfc8900-overlap-tiny-sec",
        "http-cors-rfc6454-preflight-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

"""Tests for FWV134A-D: IPv6 NDP Frag RFC 6980, OAuth mTLS RFC 8705, CSP Level 3, OAuth DPoP RFC 9449."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_ipv6_ndp_frag_rfc6980_guard_fw_auditor as FWV134A
from app.p4 import fw_enterprise_oauth_mtls_rfc8705_cert_bound_waf_auditor as FWV134B
from app.p4 import fw_enterprise_http_csp_level3_nonce_frame_waf_auditor as FWV134C
from app.p4 import fw_enterprise_oauth_dpop_rfc9449_jkt_replay_waf_auditor as FWV134D


def test_fwv134_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_ipv6_ndp_frag_rfc6980_guard_fw_auditor",
        "fw_enterprise_oauth_mtls_rfc8705_cert_bound_waf_auditor",
        "fw_enterprise_http_csp_level3_nonce_frame_waf_auditor",
        "fw_enterprise_oauth_dpop_rfc9449_jkt_replay_waf_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv134_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV134A, FWV134A.audit_ipv6_ndp_frag_rfc6980),
        (FWV134B, FWV134B.audit_oauth_mtls_rfc8705_cert_bound),
        (FWV134C, FWV134C.audit_http_csp_level3_nonce_frame),
        (FWV134D, FWV134D.audit_oauth_dpop_rfc9449_jkt_replay),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv134_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "ipv6-ndp-frag-rfc6980-sec",
        "oauth-mtls-rfc8705-cert-bound-sec",
        "http-csp-level3-nonce-frame-sec",
        "oauth-dpop-rfc9449-jkt-replay-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

"""Tests for FWV135A-D: mDNS/LLMNR RFC 6762/4795, STUN/TURN RFC 8489/8656, HTTP Cookie RFC 6265bis, JWT RFC 7519/8725."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_mdns_llmnr_rfc6762_rfc4795_poison_fw_auditor as FWV135A
from app.p4 import fw_enterprise_stun_turn_rfc8489_ssrf_relay_fw_auditor as FWV135B
from app.p4 import fw_enterprise_http_cookie_rfc6265_samesite_waf_auditor as FWV135C
from app.p4 import fw_enterprise_jwt_rfc7519_alg_jwks_pin_waf_auditor as FWV135D


def test_fwv135_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_mdns_llmnr_rfc6762_rfc4795_poison_fw_auditor",
        "fw_enterprise_stun_turn_rfc8489_ssrf_relay_fw_auditor",
        "fw_enterprise_http_cookie_rfc6265_samesite_waf_auditor",
        "fw_enterprise_jwt_rfc7519_alg_jwks_pin_waf_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv135_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV135A, FWV135A.audit_mdns_llmnr_rfc6762_rfc4795),
        (FWV135B, FWV135B.audit_stun_turn_rfc8489_ssrf_relay),
        (FWV135C, FWV135C.audit_http_cookie_rfc6265_samesite),
        (FWV135D, FWV135D.audit_jwt_rfc7519_alg_jwks_pin),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv135_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "mdns-llmnr-rfc6762-rfc4795-sec",
        "stun-turn-rfc8489-ssrf-relay-sec",
        "http-cookie-rfc6265-samesite-sec",
        "jwt-rfc7519-alg-jwks-pin-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

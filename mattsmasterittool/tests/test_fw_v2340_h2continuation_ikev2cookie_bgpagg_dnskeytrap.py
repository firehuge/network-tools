"""Tests for FWV124A-D: HTTP/2 CONTINUATION, IKEv2 Cookie, BGP ATOMIC_AGGREGATE, DNS KEYTRAP."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_http2_continuation_rfc9113_frame_flood_fw_auditor as FWV124A
from app.p4 import fw_enterprise_ikev2_cookie_challenge_rfc7296_sa_init_fw_auditor as FWV124B
from app.p4 import fw_enterprise_bgp_atomic_aggregate_rfc4271_summary_fw_auditor as FWV124C
from app.p4 import fw_enterprise_dns_keytrap_cve202350868_rrsig_limit_fw_auditor as FWV124D


def test_fwv124_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_http2_continuation_rfc9113_frame_flood_fw_auditor",
        "fw_enterprise_ikev2_cookie_challenge_rfc7296_sa_init_fw_auditor",
        "fw_enterprise_bgp_atomic_aggregate_rfc4271_summary_fw_auditor",
        "fw_enterprise_dns_keytrap_cve202350868_rrsig_limit_fw_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv124_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV124A, FWV124A.audit_http2_continuation_rfc9113),
        (FWV124B, FWV124B.audit_ikev2_cookie_rfc7296),
        (FWV124C, FWV124C.audit_bgp_atomic_aggregate_rfc4271),
        (FWV124D, FWV124D.audit_dns_keytrap_cve202350868),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv124_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "http2-continuation-rfc9113-sec",
        "ikev2-cookie-rfc7296-sec",
        "bgp-atomic-aggregate-rfc4271-sec",
        "dns-keytrap-cve202350868-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

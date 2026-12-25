"""Tests for FWV127A-D: TLS FFDHE RFC 7919, DNS CSYNC RFC 7477, BGP AIGP RFC 7311, ICMPv4 IRDP RFC 1256."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_tls_ffdhe_rfc7919_logjam_dh_fw_auditor as FWV127A
from app.p4 import fw_enterprise_dns_csync_rfc7477_parent_sync_fw_auditor as FWV127B
from app.p4 import fw_enterprise_bgp_aigp_rfc7311_boundary_scrub_fw_auditor as FWV127C
from app.p4 import fw_enterprise_icmpv4_irdp_rfc1256_router_adv_fw_auditor as FWV127D


def test_fwv127_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_tls_ffdhe_rfc7919_logjam_dh_fw_auditor",
        "fw_enterprise_dns_csync_rfc7477_parent_sync_fw_auditor",
        "fw_enterprise_bgp_aigp_rfc7311_boundary_scrub_fw_auditor",
        "fw_enterprise_icmpv4_irdp_rfc1256_router_adv_fw_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv127_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV127A, FWV127A.audit_tls_ffdhe_rfc7919),
        (FWV127B, FWV127B.audit_dns_csync_rfc7477),
        (FWV127C, FWV127C.audit_bgp_aigp_rfc7311),
        (FWV127D, FWV127D.audit_icmpv4_irdp_rfc1256),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv127_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "tls-ffdhe-rfc7919-sec",
        "dns-csync-rfc7477-sec",
        "bgp-aigp-rfc7311-sec",
        "icmpv4-irdp-rfc1256-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

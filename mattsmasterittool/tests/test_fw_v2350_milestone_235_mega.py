"""Tests for FWV125A-D Milestone 23.5 Mega-Suite: QUIC Retry, HTTP/3 QPACK, DNS ZONEMD, DNS EDE."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_quic_retry_token_rfc9000_amp_guard_fw_auditor as FWV125A
from app.p4 import fw_enterprise_http3_qpack_rfc9204_blocked_streams_fw_auditor as FWV125B
from app.p4 import fw_enterprise_dns_zonemd_rfc8976_zone_digest_fw_auditor as FWV125C
from app.p4 import fw_enterprise_dns_ede_rfc8914_diag_leak_fw_auditor as FWV125D


def test_fwv125_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_quic_retry_token_rfc9000_amp_guard_fw_auditor",
        "fw_enterprise_http3_qpack_rfc9204_blocked_streams_fw_auditor",
        "fw_enterprise_dns_zonemd_rfc8976_zone_digest_fw_auditor",
        "fw_enterprise_dns_ede_rfc8914_diag_leak_fw_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv125_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV125A, FWV125A.audit_quic_retry_token_rfc9000),
        (FWV125B, FWV125B.audit_http3_qpack_rfc9204),
        (FWV125C, FWV125C.audit_dns_zonemd_rfc8976),
        (FWV125D, FWV125D.audit_dns_ede_rfc8914),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv125_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "quic-retry-token-rfc9000-sec",
        "http3-qpack-rfc9204-sec",
        "dns-zonemd-rfc8976-sec",
        "dns-ede-rfc8914-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

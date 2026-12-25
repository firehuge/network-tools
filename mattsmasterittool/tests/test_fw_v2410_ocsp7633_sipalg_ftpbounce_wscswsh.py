"""Tests for FWV131A-D: TLS OCSP Must-Staple RFC 7633, SIP ALG/SRTP RFC 3711, FTP Bounce RFC 2577, WebSocket CSWSH/RFC 7692."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_tls_ocsp_must_staple_rfc7633_revok_fw_auditor as FWV131A
from app.p4 import fw_enterprise_sip_alg_sips_rfc3711_pinhole_fw_auditor as FWV131B
from app.p4 import fw_enterprise_ftp_bounce_rfc2577_port_alg_fw_auditor as FWV131C
from app.p4 import fw_enterprise_websocket_cswsh_rfc7692_deflate_waf_auditor as FWV131D


def test_fwv131_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_tls_ocsp_must_staple_rfc7633_revok_fw_auditor",
        "fw_enterprise_sip_alg_sips_rfc3711_pinhole_fw_auditor",
        "fw_enterprise_ftp_bounce_rfc2577_port_alg_fw_auditor",
        "fw_enterprise_websocket_cswsh_rfc7692_deflate_waf_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv131_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV131A, FWV131A.audit_tls_ocsp_must_staple_rfc7633),
        (FWV131B, FWV131B.audit_sip_alg_sips_rfc3711),
        (FWV131C, FWV131C.audit_ftp_bounce_rfc2577_alg),
        (FWV131D, FWV131D.audit_websocket_cswsh_rfc7692),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv131_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "tls-ocsp-must-staple-rfc7633-sec",
        "sip-alg-sips-rfc3711-sec",
        "ftp-bounce-rfc2577-alg-sec",
        "websocket-cswsh-rfc7692-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

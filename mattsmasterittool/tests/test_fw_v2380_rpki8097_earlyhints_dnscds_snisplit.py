"""Tests for FWV128A-D: BGP RPKI RFC 8097, HTTP 103 Early Hints, DNS CDS/CDNSKEY, TLS ClientHello Frag."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_bgp_rpki_extcomm_rfc8097_state_leak_fw_auditor as FWV128A
from app.p4 import fw_enterprise_http_early_hints_rfc8297_smuggle_fw_auditor as FWV128B
from app.p4 import fw_enterprise_dns_cds_cdnskey_rfc7344_rollover_fw_auditor as FWV128C
from app.p4 import fw_enterprise_tls_clienthello_frag_sni_split_fw_auditor as FWV128D


def test_fwv128_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_bgp_rpki_extcomm_rfc8097_state_leak_fw_auditor",
        "fw_enterprise_http_early_hints_rfc8297_smuggle_fw_auditor",
        "fw_enterprise_dns_cds_cdnskey_rfc7344_rollover_fw_auditor",
        "fw_enterprise_tls_clienthello_frag_sni_split_fw_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv128_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV128A, FWV128A.audit_bgp_rpki_extcomm_rfc8097),
        (FWV128B, FWV128B.audit_http_early_hints_rfc8297),
        (FWV128C, FWV128C.audit_dns_cds_cdnskey_rfc7344),
        (FWV128D, FWV128D.audit_tls_clienthello_frag_sni),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv128_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "bgp-rpki-extcomm-rfc8097-sec",
        "http-early-hints-rfc8297-sec",
        "dns-cds-cdnskey-rfc7344-sec",
        "tls-clienthello-frag-sni-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

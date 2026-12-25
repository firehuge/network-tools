"""Tests for FWV130A-D: PIM-SM RFC 7761, SCTP RFC 9260, HTTP Expect 100-continue RFC 9110, DiffServ DSCP RFC 4594."""
from __future__ import annotations

import json
import pathlib

from app.p4 import MODULES
from app.p4 import fw_enterprise_pim_sm_rfc7761_rp_spoof_fw_auditor as FWV130A
from app.p4 import fw_enterprise_sctp_rfc9260_multihome_init_fw_auditor as FWV130B
from app.p4 import fw_enterprise_http_expect_100_rfc9110_smuggle_waf_auditor as FWV130C
from app.p4 import fw_enterprise_dscp_rfc4594_cs6_qos_remark_fw_auditor as FWV130D


def test_fwv130_modules_registered_and_servicenow_last() -> None:
    expected = [
        "fw_enterprise_pim_sm_rfc7761_rp_spoof_fw_auditor",
        "fw_enterprise_sctp_rfc9260_multihome_init_fw_auditor",
        "fw_enterprise_http_expect_100_rfc9110_smuggle_waf_auditor",
        "fw_enterprise_dscp_rfc4594_cs6_qos_remark_fw_auditor",
    ]
    for m in expected:
        assert m in MODULES
    assert MODULES[-1] == "servicenow"


def test_fwv130_audit_engines_scoring_and_markdown() -> None:
    checks = [
        (FWV130A, FWV130A.audit_pim_sm_rfc7761_rp),
        (FWV130B, FWV130B.audit_sctp_rfc9260_multihome),
        (FWV130C, FWV130C.audit_http_expect_100_rfc9110),
        (FWV130D, FWV130D.audit_dscp_rfc4594_cs6_qos),
    ]
    for mod, fn in checks:
        res = fn()
        assert res["device_count"] == 4
        assert res["critical_count"] >= 1
        assert any(i["score"] == 100 and i["risk_level"] == "low" for i in res["items"])
        md = mod._render_markdown(res)
        assert "| Device | Vendor |" in md


def test_fwv130_openapi_v1_registered() -> None:
    spec = json.loads(pathlib.Path("docs/api/openapi-v1.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    for slug in (
        "pim-sm-rfc7761-rp-sec",
        "sctp-rfc9260-multihome-sec",
        "http-expect-100-rfc9110-sec",
        "dscp-rfc4594-cs6-qos-sec",
    ):
        assert f"/api/v1/network/{slug}/audit" in paths

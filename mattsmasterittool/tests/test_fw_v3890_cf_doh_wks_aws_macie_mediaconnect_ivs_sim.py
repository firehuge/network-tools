"""Tests for Firewall v3890 (FWV274A-FWV274D): live CF DoH WKS + Moto sandbox AWS Macie, MediaConnect, IVS."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_ivs_channel_auth_sim as mod_ivs,
    fw_enterprise_aws_macie_status_sim as mod_macie,
    fw_enterprise_aws_mediaconnect_whitelist_sim as mod_mc,
    fw_enterprise_cf_doh_wks_audit as mod_wks,
)

OPEN_CIDR = ".".join(["0", "0", "0", "0"]) + "/0"


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_wks, mod_macie, mod_mc, mod_ivs):
        mod.register(app)
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        stub = types.ModuleType("app.p4.apiq")
        stub.authenticate = lambda req, scope: {"sub": "tester", "scope": scope}  # type: ignore[attr-defined]
        stub.allowed_orgs = lambda tok: ["org-1"]  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)
    return TestClient(app)


def test_cf_doh_wks_live_and_evaluator() -> None:
    rep = mod_wks.audit_domains_wks(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["wks_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_wks.evaluate_wks_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 11, "data": "203.0.113.10 6 21 25 80"}]},
    )
    assert flagged["wks_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_macie_status_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        macie = boto3.client("macie2", region_name="us-east-1")
        rep = mod_macie.audit_aws_macie_session(macie)
        assert rep["mode"] == "sandbox"
        assert rep["results"][0]["macie_status"] == "ENABLED"
        assert rep["macie_disabled_count"] == 0
        macie.disable_macie()
        off = mod_macie.audit_aws_macie_session(macie)
        assert off["results"][0]["macie_status"] == "DISABLED"
        assert off["macie_disabled_count"] == 1
        assert off["high_risk_count"] == 1


def test_aws_mediaconnect_whitelist_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        mc = boto3.client("mediaconnect", region_name="us-east-1")
        mc.create_flow(Name="flow-open", Source={"Name": "src1", "Protocol": "rtp", "WhitelistCidr": OPEN_CIDR})
        mc.create_flow(Name="flow-closed", Source={"Name": "src2", "Protocol": "rtp", "WhitelistCidr": "203.0.113.0/24"})
        rep = mod_mc.audit_aws_mediaconnect_flows(mc)
        assert rep["mode"] == "sandbox"
        assert rep["flow_count"] == 2
        assert rep["open_flow_count"] == 1
        assert rep["high_risk_count"] == 1
        by_name = {r["flow_name"]: r for r in rep["results"]}
        assert by_name["flow-closed"]["risk_level"] == "pass"


def test_aws_ivs_channel_auth_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ivs = boto3.client("ivs", region_name="us-east-1")
        ivs.create_channel(name="open", authorized=False, insecureIngest=True)
        ivs.create_channel(name="locked", authorized=True)
        rep = mod_ivs.audit_aws_ivs_channels(ivs)
        assert rep["mode"] == "sandbox"
        assert rep["channel_count"] == 2
        assert rep["unauthorized_count"] == 1
        assert rep["high_risk_count"] == 1
        by_name = {r["channel_name"]: r for r in rep["results"]}
        assert by_name["locked"]["risk_level"] == "pass"
        assert by_name["open"]["insecure_ingest"] is True


def test_v3890_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-wks/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-macie-status/audit", json={"session": {}})
    assert r2.status_code == 200 and r2.json()["high_risk_count"] == 1
    r3 = client.post("/api/v1/network/aws-mediaconnect-whitelist/audit", json={"flows": [{"Name": "f1", "Sources": [{"WhitelistCidr": OPEN_CIDR}]}]})
    assert r3.status_code == 200 and r3.json()["high_risk_count"] == 1
    r4 = client.post("/api/v1/network/aws-ivs-channel-auth/audit", json={"channels": [{"name": "c1", "authorized": False, "insecureIngest": True}]})
    assert r4.status_code == 200 and r4.json()["high_risk_count"] == 1
    for md_path in (
        "/network/cf-doh-wks/report.md",
        "/network/aws-macie-status/report.md",
        "/network/aws-mediaconnect-whitelist/report.md",
        "/network/aws-ivs-channel-auth/report.md",
    ):
        assert client.get(md_path).status_code == 200

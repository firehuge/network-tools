"""Tests for Firewall v3880 (FWV273A-FWV273D): live CF DoH MINFO + Moto sandbox AWS Managed Prometheus, OpenSearch Serverless, Bedrock."""
from __future__ import annotations

import json
import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_amp_logging_sim as mod_amp,
    fw_enterprise_aws_aoss_policy_sim as mod_aoss,
    fw_enterprise_aws_bedrock_invocation_logging_sim as mod_br,
    fw_enterprise_cf_doh_minfo_audit as mod_minfo,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_minfo, mod_amp, mod_aoss, mod_br):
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


def test_cf_doh_minfo_live_and_evaluator() -> None:
    rep = mod_minfo.audit_domains_minfo(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["minfo_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_minfo.evaluate_minfo_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 14, "data": "list.example.org. errors.example.org."}]},
    )
    assert flagged["minfo_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_amp_logging_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        amp = boto3.client("amp", region_name="us-east-1")
        w1 = amp.create_workspace(alias="metrics-logged")["workspaceId"]
        amp.create_workspace(alias="metrics-nolog")
        amp.create_logging_configuration(
            workspaceId=w1,
            logGroupArn="arn:aws:logs:us-east-1:123456789012:log-group:/aws/amp/metrics",
        )
        rep = mod_amp.audit_aws_amp_workspaces(amp)
        assert rep["mode"] == "sandbox"
        assert rep["workspace_count"] == 2
        assert rep["logging_disabled_count"] == 1
        by_alias = {r["alias"]: r for r in rep["results"]}
        assert by_alias["metrics-logged"]["logging_enabled"] is True
        assert by_alias["metrics-nolog"]["risk_level"] == "medium"


def test_aws_aoss_policy_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        aoss = boto3.client("opensearchserverless", region_name="us-east-1")
        aoss.create_security_policy(name="netpub", type="network", policy=json.dumps([{"Rules": [{"ResourceType": "dashboard", "Resource": ["collection/pub"]}], "AllowFromPublic": True}]))
        aoss.create_security_policy(name="netpriv", type="network", policy=json.dumps([{"Rules": [{"ResourceType": "collection", "Resource": ["collection/priv"]}], "AllowFromPublic": False, "SourceVPCEs": ["vpce-0123"]}]))
        aoss.create_security_policy(name="encaws", type="encryption", policy=json.dumps({"Rules": [{"ResourceType": "collection", "Resource": ["collection/pub"]}], "AWSOwnedKey": True}))
        aoss.create_security_policy(name="enccmk", type="encryption", policy=json.dumps({"Rules": [{"ResourceType": "collection", "Resource": ["collection/priv"]}], "AWSOwnedKey": False, "KmsARN": "arn:aws:kms:us-east-1:123456789012:key/cmk-aoss"}))
        rep = mod_aoss.audit_aws_aoss_policies(aoss)
        assert rep["mode"] == "sandbox"
        assert rep["policy_count"] == 4
        assert rep["public_policy_count"] == 1
        assert rep["high_risk_count"] == 1
        by_name = {r["policy_name"]: r for r in rep["results"]}
        assert by_name["netpriv"]["risk_level"] == "pass"
        assert by_name["enccmk"]["customer_managed_kms"] is True
        assert by_name["encaws"]["risk_level"] == "medium"


def test_aws_bedrock_invocation_logging_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        br = boto3.client("bedrock", region_name="us-east-1")
        rep = mod_br.audit_aws_bedrock_logging(br)
        assert rep["mode"] == "sandbox"
        assert rep["logging_disabled_count"] == 1
        assert rep["high_risk_count"] == 1
        br.put_model_invocation_logging_configuration(loggingConfig={
            "cloudWatchConfig": {"logGroupName": "/aws/bedrock/invocations", "roleArn": "arn:aws:iam::123456789012:role/bedrock-logs"},
            "textDataDeliveryEnabled": True,
        })
        fixed = mod_br.audit_aws_bedrock_logging(br)
        assert fixed["logging_disabled_count"] == 0
        assert fixed["results"][0]["cloudwatch_logging"] is True
        assert fixed["results"][0]["risk_level"] == "pass"


def test_v3880_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-minfo/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-amp-logging/audit", json={"workspaces": [{"workspaceId": "ws-1", "alias": "m", "loggingConfiguration": {}}]})
    assert r2.status_code == 200 and r2.json()["logging_disabled_count"] == 1
    r3 = client.post("/api/v1/network/aws-aoss-policy/audit", json={"policies": [{"name": "netpub", "type": "network", "policy": [{"AllowFromPublic": True}]}]})
    assert r3.status_code == 200 and r3.json()["high_risk_count"] == 1
    r4 = client.post("/api/v1/network/aws-bedrock-invocation-logging/audit", json={"logging": {}})
    assert r4.status_code == 200 and r4.json()["high_risk_count"] == 1
    for md_path in (
        "/network/cf-doh-minfo/report.md",
        "/network/aws-amp-logging/report.md",
        "/network/aws-aoss-policy/report.md",
        "/network/aws-bedrock-invocation-logging/report.md",
    ):
        assert client.get(md_path).status_code == 200

"""Tests for Firewall v3800 (FWV265A-FWV265D): live CF DoH DLV + Moto sandbox AWS VPCE/OIDC/CW-MetricFilter."""
from __future__ import annotations

import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_cloudwatch_log_metric_filter_sim as mod_cwmf,
    fw_enterprise_aws_ec2_vpc_endpoints_dns_sim as mod_vpce,
    fw_enterprise_aws_iam_saml_oidc_provider_sim as mod_oidc,
    fw_enterprise_cf_doh_dlv_audit as mod_dlv,
)


def _stub_apiq(monkeypatch: pytest.MonkeyPatch) -> None:
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"org_ids": [1], "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: [1])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"org_ids": [1], "scope": scope},
                allowed_orgs=lambda tok: [1],
            ),
        )


def test_cf_doh_dlv_live_and_eval() -> None:
    live = mod_dlv.audit_cf_doh_dlv(["cloudflare.com"])
    assert live["domain_count"] == 1
    assert live["results"][0]["http_status"] == 200
    assert live["results"][0]["dns_status"] == 0
    assert live["results"][0]["dnssec_ad"] is True
    assert live["results"][0]["risk_level"] == "pass"

    legacy = mod_dlv.evaluate_dlv_response(
        "legacy.example.org",
        200,
        {"Status": 0, "AD": True, "Answer": [{"type": 32769, "data": "12345 8 1 AABBCCDD"}]},
    )
    assert legacy["deprecated_dlv_count"] == 1
    assert legacy["weak_digest_count"] == 1
    assert legacy["risk_level"] == "high"


def test_aws_ec2_vpce_dns_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc_id = ec2.create_vpc(CidrBlock="192.0.2.0/24")["Vpc"]["VpcId"]
        sub_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="192.0.2.0/25")["Subnet"]["SubnetId"]
        ec2.create_vpc_endpoint(
            VpcId=vpc_id,
            VpcEndpointType="Interface",
            ServiceName="com.amazonaws.us-east-1.sts",
            SubnetIds=[sub_id],
            PrivateDnsEnabled=False,
        )
        rep = mod_vpce.audit_aws_ec2_vpc_endpoints_dns(ec2)
        assert rep["mode"] == "sandbox"
        assert rep["endpoint_count"] == 1
        assert rep["missing_private_dns_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_iam_oidc_provider_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        iam.create_open_id_connect_provider(
            Url="https://token.actions.githubusercontent.com",
            ClientIDList=["sts.amazonaws.com"],
            ThumbprintList=["a" * 40],
        )
        iam.create_open_id_connect_provider(
            Url="https://bad-idp.example.org",
            ClientIDList=["*"],
            ThumbprintList=["b" * 40],
        )
        rep = mod_oidc.audit_aws_iam_oidc_providers(iam)
        assert rep["mode"] == "sandbox"
        assert rep["provider_count"] == 2
        assert rep["wildcard_client_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_cw_log_metric_filter_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        logs = boto3.client("logs", region_name="us-east-1")
        logs.create_log_group(logGroupName="/aws/cloudtrail/sec")
        logs.put_metric_filter(
            logGroupName="/aws/cloudtrail/sec",
            filterName="cis-root",
            filterPattern='{ $.userIdentity.type = "Root" }',
            metricTransformations=[{"metricName": "RootCount", "metricNamespace": "CIS", "metricValue": "1"}],
        )
        rep = mod_cwmf.audit_aws_cw_log_metric_filters(logs, "/aws/cloudtrail/sec")
        assert rep["mode"] == "sandbox"
        assert rep["covered_cis_controls"] == 1
        assert rep["missing_control_count"] == 3
        assert rep["results"][0]["risk_level"] == "medium"


def test_v3800_routes_and_exports(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    app = FastAPI()
    for mod in (mod_dlv, mod_vpce, mod_oidc, mod_cwmf):
        mod.register(app)
    client = TestClient(app)

    assert client.post("/api/v1/network/aws-ec2-vpce-dns/audit", json={"vpc_endpoints": []}).status_code == 200
    assert client.post("/api/v1/network/aws-iam-oidc-provider/audit", json={"providers": []}).status_code == 200
    assert client.post("/api/v1/network/aws-cw-metric-filter/audit", json={"metric_filters": []}).status_code == 200
    for path in (
        "/network/cf-doh-dlv/export.md",
        "/network/aws-ec2-vpce-dns/export.md",
        "/network/aws-iam-oidc-provider/export.md",
        "/network/aws-cw-metric-filter/export.md",
    ):
        r = client.get(path)
        assert r.status_code == 200
        assert r.text.startswith("# ")

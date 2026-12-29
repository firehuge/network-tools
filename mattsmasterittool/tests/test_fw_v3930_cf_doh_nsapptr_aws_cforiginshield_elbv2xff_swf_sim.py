"""Tests for Firewall v3930 (FWV278A-FWV278D): live CF DoH NSAP-PTR + Moto sandbox AWS CloudFront origin shield, ELBv2 XFF, SWF retention."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_cloudfront_origin_shield_sim as mod_cf,
    fw_enterprise_aws_elbv2_xff_sim as mod_xff,
    fw_enterprise_aws_swf_retention_sim as mod_swf,
    fw_enterprise_cf_doh_nsapptr_audit as mod_np,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_np, mod_cf, mod_xff, mod_swf):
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


def _dist_config(ref: str, shield: bool) -> dict:
    origin = {
        "Id": "o1",
        "DomainName": "origin.example.com",
        "CustomOriginConfig": {
            "HTTPPort": 80,
            "HTTPSPort": 443,
            "OriginProtocolPolicy": "https-only",
            "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
        },
    }
    if shield:
        origin["OriginShield"] = {"Enabled": True, "OriginShieldRegion": "us-east-1"}
    else:
        origin["OriginShield"] = {"Enabled": False}
    return {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [origin]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "o1",
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
        },
    }


def test_cf_doh_nsapptr_live_and_evaluator() -> None:
    rep = mod_np.audit_domains_nsap_ptr(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["nsap_ptr_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_np.evaluate_nsap_ptr_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 23, "data": "host.example.org."}]},
    )
    assert flagged["nsap_ptr_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_cloudfront_origin_shield_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        cf = boto3.client("cloudfront", region_name="us-east-1")
        cf.create_distribution(DistributionConfig=_dist_config("shielded", True))
        cf.create_distribution(DistributionConfig=_dist_config("open", False))
        rep = mod_cf.audit_aws_cloudfront_origin_shield(cf)
        assert rep["mode"] == "sandbox"
        assert rep["distribution_count"] == 2
        assert rep["unshielded_count"] == 1
        risks = sorted(r["risk_level"] for r in rep["results"])
        assert risks == ["medium", "pass"]


def test_aws_elbv2_xff_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
        s1 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.10.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        s2 = ec2.create_subnet(VpcId=vpc, CidrBlock="10.10.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        elb = boto3.client("elbv2", region_name="us-east-1")
        preserve = elb.create_load_balancer(Name="alb-preserve", Subnets=[s1, s2], Type="application")["LoadBalancers"][0]["LoadBalancerArn"]
        elb.modify_load_balancer_attributes(LoadBalancerArn=preserve, Attributes=[{"Key": "routing.http.xff_header_processing.mode", "Value": "preserve"}])
        elb.create_load_balancer(Name="alb-default", Subnets=[s1, s2], Type="application")
        elb.create_load_balancer(Name="nlb-skip", Subnets=[s1, s2], Type="network")
        rep = mod_xff.audit_aws_elbv2_xff(elb)
        assert rep["mode"] == "sandbox"
        assert rep["load_balancer_count"] == 2
        assert rep["xff_preserved_count"] == 1
        assert rep["high_risk_count"] == 1
        by_name = {r["load_balancer"]: r for r in rep["results"]}
        assert by_name["alb-default"]["xff_processing_mode"] == "append"
        assert by_name["alb-default"]["risk_level"] == "pass"


def test_aws_swf_retention_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        swf = boto3.client("swf", region_name="us-east-1")
        swf.register_domain(name="dom-none", workflowExecutionRetentionPeriodInDays="NONE")
        swf.register_domain(name="dom-short", workflowExecutionRetentionPeriodInDays="1")
        swf.register_domain(name="dom-ok", workflowExecutionRetentionPeriodInDays="90")
        rep = mod_swf.audit_aws_swf_domains(swf)
        assert rep["mode"] == "sandbox"
        assert rep["domain_count"] == 3
        assert rep["short_retention_count"] == 2
        assert rep["high_risk_count"] == 1
        by_name = {r["domain_name"]: r for r in rep["results"]}
        assert by_name["dom-short"]["risk_level"] == "medium"
        assert by_name["dom-ok"]["risk_level"] == "pass"


def test_v3930_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-nsapptr/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-cloudfront-origin-shield/audit", json={"distributions": [{"Id": "D1", "Origins": {"Items": [{"Id": "o1", "OriginShield": {"Enabled": False}}]}}]})
    assert r2.status_code == 200 and r2.json()["unshielded_count"] == 1
    r3 = client.post("/api/v1/network/aws-elbv2-xff/audit", json={"load_balancers": [{"LoadBalancerName": "alb", "Type": "application", "Attributes": [{"Key": "routing.http.xff_header_processing.mode", "Value": "preserve"}]}]})
    assert r3.status_code == 200 and r3.json()["high_risk_count"] == 1
    r4 = client.post("/api/v1/network/aws-swf-retention/audit", json={"domains": [{"name": "d1", "configuration": {"workflowExecutionRetentionPeriodInDays": "NONE"}}]})
    assert r4.status_code == 200 and r4.json()["high_risk_count"] == 1
    for md_path in (
        "/network/cf-doh-nsapptr/report.md",
        "/network/aws-cloudfront-origin-shield/report.md",
        "/network/aws-elbv2-xff/report.md",
        "/network/aws-swf-retention/report.md",
    ):
        assert client.get(md_path).status_code == 200

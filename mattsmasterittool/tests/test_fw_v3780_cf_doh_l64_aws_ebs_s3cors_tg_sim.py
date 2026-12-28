"""Tests for Firewall v3780 (FWV263A-FWV263D): live CF DoH L64 + Moto sandbox AWS EBS/S3-CORS/ELBv2-TG."""
from __future__ import annotations

import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_ec2_ebs_volume_sim as mod_ebs,
    fw_enterprise_aws_elbv2_target_group_sim as mod_tg,
    fw_enterprise_aws_s3_cors_website_sim as mod_s3,
    fw_enterprise_cf_doh_l64_audit as mod_l64,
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


def test_cf_doh_l64_live_and_eval(monkeypatch: pytest.MonkeyPatch) -> None:
    # Live zero-key Cloudflare DoH L64 probe
    live = mod_l64.audit_cf_doh_l64(["cloudflare.com"])
    assert live["domain_count"] == 1
    assert live["results"][0]["http_status"] == 200
    assert live["results"][0]["dns_status"] == 0
    assert live["results"][0]["dnssec_ad"] is True

    # Mocked valid multi-homed + malformed L64 syntax checks
    good = mod_l64.evaluate_l64_response(
        "example.org",
        200,
        {
            "Status": 0,
            "AD": True,
            "Answer": [
                {"type": 106, "data": "10 2001:0db8:1140:1000"},
                {"type": 106, "data": "20 2001:0db8:2140:2000"},
            ],
        },
    )
    assert good["risk_level"] == "pass"
    assert good["valid_locator_count"] == 2
    assert good["min_preference"] == 10

    bad = mod_l64.evaluate_l64_response(
        "example.net",
        200,
        {"Status": 0, "AD": False, "Answer": [{"type": 106, "data": "bad-data"}]},
    )
    assert bad["risk_level"] == "high"
    assert bad["malformed_count"] == 1


def test_aws_ec2_ebs_volume_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        v_bad = ec2.create_volume(AvailabilityZone="us-east-1a", Size=50, VolumeType="gp2", Encrypted=False)["VolumeId"]
        v_ok = ec2.create_volume(AvailabilityZone="us-east-1a", Size=20, VolumeType="gp3", Encrypted=True)["VolumeId"]
        rep = mod_ebs.audit_aws_ec2_ebs_volumes(ec2, volume_ids=[v_bad, v_ok])
        assert rep["mode"] == "sandbox"
        assert rep["volume_count"] == 2
        assert rep["unencrypted_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_s3_cors_website_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="audit-bad-cors-web-1")
        s3.put_bucket_cors(
            Bucket="audit-bad-cors-web-1",
            CORSConfiguration={"CORSRules": [{"AllowedOrigins": ["*"], "AllowedMethods": ["GET", "PUT", "DELETE"]}]},
        )
        s3.put_bucket_website(
            Bucket="audit-bad-cors-web-1",
            WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}},
        )
        s3.create_bucket(Bucket="audit-clean-bkt-2")

        rep = mod_s3.audit_aws_s3_cors_website(s3, bucket_names=["audit-bad-cors-web-1", "audit-clean-bkt-2"])
        assert rep["mode"] == "sandbox"
        assert rep["bucket_count"] == 2
        assert rep["wildcard_mutating_count"] == 1
        assert rep["website_enabled_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_elbv2_target_group_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        vpc_id = ec2.create_vpc(CidrBlock="192.0.2.0/24")["Vpc"]["VpcId"]
        elbv2 = boto3.client("elbv2", region_name="us-east-1")
        elbv2.create_target_group(
            Name="tg-cleartext-http",
            Protocol="HTTP",
            Port=80,
            VpcId=vpc_id,
            HealthCheckProtocol="HTTP",
            HealthCheckPath="/health",
        )
        elbv2.create_target_group(
            Name="tg-encrypted-https",
            Protocol="HTTPS",
            Port=443,
            VpcId=vpc_id,
            HealthCheckProtocol="HTTPS",
            HealthCheckPath="/health",
        )
        rep = mod_tg.audit_aws_elbv2_target_groups(elbv2)
        assert rep["mode"] == "sandbox"
        assert rep["target_group_count"] == 2
        assert rep["cleartext_backend_count"] == 1
        assert rep["high_risk_count"] == 1


def test_v3780_routes_and_exports(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    app = FastAPI()
    for mod in (mod_l64, mod_ebs, mod_s3, mod_tg):
        mod.register(app)
    client = TestClient(app)

    assert client.post("/api/v1/network/aws-ec2-ebs-volume/audit", json={"volumes": []}).status_code == 200
    assert client.post("/api/v1/network/aws-s3-cors-website/audit", json={"buckets": []}).status_code == 200
    assert client.post("/api/v1/network/aws-elbv2-target-group/audit", json={"target_groups": []}).status_code == 200
    for path in (
        "/network/cf-doh-l64/export.md",
        "/network/aws-ec2-ebs-volume/export.md",
        "/network/aws-s3-cors-website/export.md",
        "/network/aws-elbv2-target-group/export.md",
    ):
        r = client.get(path)
        assert r.status_code == 200
        assert r.text.startswith("# ")

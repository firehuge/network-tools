"""Tests for Firewall v3730 (FWV258A-FWV258D): live CF DoH APL + Moto sandbox AWS R53 HC/S3 Enc/IAM Policy."""
from __future__ import annotations

import asyncio
import sys
import types

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_iam_password_policy_sim as FWV258D,
    fw_enterprise_aws_route53_healthcheck_sim as FWV258B,
    fw_enterprise_aws_s3_encryption_logging_sim as FWV258C,
    fw_enterprise_cf_doh_apl_audit as FWV258A,
)


def _stub_apiq(monkeypatch):
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "test", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"sub": "test", "scope": scope},
                allowed_orgs=lambda tok: ["org-1"],
            ),
        )


def test_fwv258a_cf_doh_apl_live_and_fixture(monkeypatch):
    _stub_apiq(monkeypatch)
    # Live Cloudflare DoH check
    live = FWV258A.audit_cf_doh_apl(domains=["cloudflare.com"])
    assert live["total_domains"] == 1
    assert live["rows"][0]["http_status"] == 200
    assert live["rows"][0]["dnssec_ad"] is True

    # Deterministic fixture with broad prefix + RFC 1918 leak
    fix = FWV258A.audit_cf_doh_apl(
        domains=["apl-risk.example.org"],
        fixture_responses={
            "apl-risk.example.org": {
                "Status": 0,
                "AD": False,
                "Answer": [{"type": 42, "data": "1:10.0.0.0/8 !1:198.51.100.0/24"}],
            }
        },
    )
    row = fix["rows"][0]
    assert row["apl_count"] == 1
    assert row["broad_prefix_count"] >= 1
    assert row["rfc1918_leak_count"] >= 1
    assert row["risk_level"] == "high"

    app = FastAPI()
    FWV258A.register(app)
    tc = TestClient(app)
    r = tc.post("/api/v1/network/cf-doh-apl/audit", json={"domains": ["apl-risk.example.org"], "fixture_responses": {"apl-risk.example.org": {"Status": 0, "AD": True, "Answer": []}}})
    assert r.status_code == 200
    assert r.json()["rows"][0]["risk_level"] == "low"


def test_fwv258b_moto_aws_route53_healthchecks(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        r53 = boto3.client("route53", region_name="us-east-1")
        r53.create_health_check(
            CallerReference="hc-http-1",
            HealthCheckConfig={
                "Type": "HTTP",
                "FullyQualifiedDomainName": "legacy.example.com",
                "Port": 80,
                "ResourcePath": "/health",
                "RequestInterval": 30,
                "FailureThreshold": 3,
            },
        )
        r53.create_health_check(
            CallerReference="hc-https-2",
            HealthCheckConfig={
                "Type": "HTTPS",
                "FullyQualifiedDomainName": "edge.example.com",
                "Port": 443,
                "ResourcePath": "/health",
                "RequestInterval": 30,
                "FailureThreshold": 3,
                "EnableSNI": True,
            },
        )
        res = FWV258B.audit_aws_route53_healthchecks(client=r53)
        assert res["verification_tier"] == "sandbox"
        assert res["total_health_checks"] == 2
        assert res["high_risk_count"] == 1
        by_target = {row["target"]: row for row in res["rows"]}
        assert by_target["legacy.example.com"]["risk_level"] == "high"
        assert by_target["edge.example.com"]["risk_level"] == "low"

        app = FastAPI()
        FWV258B.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-route53-healthcheck-sim/audit", json={"region": "us-east-1"})
        assert r.status_code == 200
        assert r.json()["total_health_checks"] == 2


def test_fwv258c_moto_aws_s3_encryption_logging(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="audit-logs-sink", ACL="log-delivery-write")
        s3.create_bucket(Bucket="plain-app-bkt")
        s3.create_bucket(Bucket="hardened-kms-bkt")
        s3.put_bucket_encryption(
            Bucket="hardened-kms-bkt",
            ServerSideEncryptionConfiguration={
                "Rules": [
                    {
                        "ApplyServerSideEncryptionByDefault": {
                            "SSEAlgorithm": "aws:kms",
                            "KMSMasterKeyID": "alias/aws/s3",
                        },
                        "BucketKeyEnabled": True,
                    }
                ]
            },
        )
        s3.put_bucket_logging(
            Bucket="hardened-kms-bkt",
            BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": "audit-logs-sink", "TargetPrefix": "s3/"}},
        )
        res = FWV258C.audit_aws_s3_encryption_logging(
            bucket_names=["plain-app-bkt", "hardened-kms-bkt"], client=s3
        )
        assert res["verification_tier"] == "sandbox"
        assert res["total_buckets"] == 2
        by_bkt = {row["bucket"]: row for row in res["rows"]}
        assert by_bkt["plain-app-bkt"]["risk_level"] == "high"
        assert by_bkt["hardened-kms-bkt"]["risk_level"] == "low"
        assert by_bkt["hardened-kms-bkt"]["logging_enabled"] is True

        app = FastAPI()
        FWV258C.register(app)
        tc = TestClient(app)
        r = tc.post(
            "/api/v1/network/aws-s3-encryption-logging-sim/audit",
            json={"region": "us-east-1", "bucket_names": ["hardened-kms-bkt"]},
        )
        assert r.status_code == 200
        assert r.json()["rows"][0]["sse_algorithm"] == "aws:kms"


def test_fwv258d_moto_aws_iam_password_policy(monkeypatch):
    moto = pytest.importorskip("moto")
    import boto3

    _stub_apiq(monkeypatch)
    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        weak = FWV258D.audit_aws_iam_password_policy(client=iam)
        assert weak["rows"][0]["policy_present"] is False
        assert weak["rows"][0]["risk_level"] == "high"

        iam.update_account_password_policy(
            MinimumPasswordLength=14,
            RequireSymbols=True,
            RequireNumbers=True,
            RequireUppercaseCharacters=True,
            RequireLowercaseCharacters=True,
            AllowUsersToChangePassword=True,
            MaxPasswordAge=90,
            PasswordReusePrevention=24,
        )
        strong = FWV258D.audit_aws_iam_password_policy(client=iam)
        assert strong["rows"][0]["policy_present"] is True
        assert strong["rows"][0]["risk_level"] == "low"

        app = FastAPI()
        FWV258D.register(app)
        tc = TestClient(app)
        r = tc.post("/api/v1/network/aws-iam-password-policy-sim/audit", json={"region": "us-east-1"})
        assert r.status_code == 200
        assert r.json()["rows"][0]["min_length"] == 14

"""Tests for Firewall v3540 (FWV239A-FWV239D): Live CF DoH TXT SaaS + Moto AWS OpenSearch/CloudTrail/KMS sandbox."""

from __future__ import annotations

import json
import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_cf_doh_txt_saas_verification_shadow_it_fw_auditor as fw239a,
    fw_enterprise_aws_opensearch_vpc_https_tls_sandbox_sim_fw_auditor as fw239b,
    fw_enterprise_aws_cloudtrail_network_audit_kms_sandbox_sim_fw_auditor as fw239c,
    fw_enterprise_aws_kms_key_policy_rotation_sandbox_sim_fw_auditor as fw239d,
)


def test_fwv239a_live_cf_doh_txt_saas_exposure():
    live_res = fw239a.audit_cf_doh_txt_saas_exposure("cloudflare.com", live=True)
    assert live_res["source_mode"] == "live_public_api"
    assert live_res["txt_record_count"] >= 1

    bad = fw239a.audit_cf_doh_txt_saas_exposure(
        "sprawl.example.com",
        doh_payload={
            "Status": 0,
            "AD": False,
            "Answer": [
                {"type": 16, "data": '"google-site-verification=aaa"'},
                {"type": 16, "data": '"google-site-verification=bbb"'},
                {"type": 16, "data": '"ms=ms12345"'},
            ],
        },
    )
    assert bad["saas_verification_count"] == 3
    assert bad["duplicate_vendor_tokens"] == 1
    assert bad["finding_count"] == 2


def test_fwv239b_moto_aws_opensearch_vpc_https_tls_sandbox():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        os_cli = boto3.client("opensearch", region_name="us-east-1")
        os_cli.create_domain(
            DomainName="os-exposed-01",
            DomainEndpointOptions={"EnforceHTTPS": False, "TLSSecurityPolicy": "Policy-Min-TLS-1-0-2019-07"},
            NodeToNodeEncryptionOptions={"Enabled": False},
        )
        res = fw239b.audit_aws_opensearch_vpc_https_tls(opensearch_client=os_cli, region="us-east-1")
        assert res["environment_tier"] == "sandbox"
        assert res["domain_count"] == 1
        assert res["public_endpoint_count"] == 1
        assert res["https_not_enforced_count"] == 1
        assert res["weak_tls_policy_count"] == 1
        assert res["node_encryption_disabled_count"] == 1
        assert res["finding_count"] == 4


def test_fwv239c_moto_aws_cloudtrail_network_audit_kms_sandbox():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="ct-audit-bucket-sandbox")
        ct = boto3.client("cloudtrail", region_name="us-east-1")
        ct.create_trail(
            Name="fw-trail-01",
            S3BucketName="ct-audit-bucket-sandbox",
            IsMultiRegionTrail=False,
            EnableLogFileValidation=False,
        )
        res = fw239c.audit_aws_cloudtrail_network_audit_kms(cloudtrail_client=ct, region="us-east-1")
        assert res["environment_tier"] == "sandbox"
        assert res["trail_count"] == 1
        assert res["single_region_count"] == 1
        assert res["log_validation_disabled_count"] == 1
        assert res["unencrypted_count"] == 1
        assert res["inactive_logging_count"] == 1
        assert res["finding_count"] == 4


def test_fwv239d_moto_aws_kms_key_policy_rotation_sandbox():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        kms = boto3.client("kms", region_name="us-east-1")
        bad_pol = json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Sid": "Open", "Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "kms:*", "Resource": "*"}],
        })
        kms.create_key(Description="fw-cmk-exposed", Policy=bad_pol)
        res = fw239d.audit_aws_kms_key_policy_rotation(kms_client=kms, region="us-east-1")
        assert res["environment_tier"] == "sandbox"
        assert res["key_count"] == 1
        assert res["rotation_disabled_count"] == 1
        assert res["wildcard_policy_count"] == 1
        assert res["finding_count"] == 2


def test_fwv239_api_routes_order_independent(monkeypatch):
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "test", "org_id": 1})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: [1])
    else:
        stub = types.SimpleNamespace(
            authenticate=lambda req, scope: {"sub": "test", "org_id": 1},
            allowed_orgs=lambda tok: [1],
        )
        monkeypatch.setitem(sys.modules, "app.p4.apiq", stub)

    app = FastAPI()
    for mod in (fw239a, fw239b, fw239c, fw239d):
        mod.register(app)
    client = TestClient(app)

    r1 = client.post("/api/v1/network/cf-doh-txt-saas-verification-shadow-it/audit", json={"domain": "clean.example.com", "doh_payload": {"Status": 0, "AD": True, "Answer": []}})
    assert r1.status_code == 200 and r1.json()["grade"] == "A"

    r2 = client.post("/api/v1/network/aws-opensearch-vpc-https-tls-sandbox/audit", json={"region": "us-east-1", "snapshot": {"Domains": []}})
    assert r2.status_code == 200 and r2.json()["environment_tier"] == "sandbox"

    r3 = client.post("/api/v1/network/aws-cloudtrail-network-audit-kms-sandbox/audit", json={"region": "us-east-1", "snapshot": {"Trails": []}})
    assert r3.status_code == 200 and r3.json()["environment_tier"] == "sandbox"

    r4 = client.post("/api/v1/network/aws-kms-key-policy-rotation-sandbox/audit", json={"region": "us-east-1", "snapshot": {"Keys": []}})
    assert r4.status_code == 200 and r4.json()["environment_tier"] == "sandbox"

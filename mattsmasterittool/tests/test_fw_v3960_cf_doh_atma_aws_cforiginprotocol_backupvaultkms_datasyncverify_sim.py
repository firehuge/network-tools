"""Tests for Firewall v3960 (FWV281A-FWV281D): live CF DoH ATMA + Moto sandbox AWS CloudFront origin protocol, Backup vault KMS, DataSync verification."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_cloudfront_origin_protocol_sim as mod_cf,
    fw_enterprise_aws_datasync_verify_sim as mod_ds,
    fw_enterprise_aws_backup_vault_kms_sim as mod_kms,
    fw_enterprise_cf_doh_atma_audit as mod_atma,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_atma, mod_cf, mod_kms, mod_ds):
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


def _dist_config(ref: str, policy: str) -> dict:
    return {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": True,
        "Origins": {"Quantity": 1, "Items": [{
            "Id": "o1",
            "DomainName": "origin.example.com",
            "CustomOriginConfig": {
                "HTTPPort": 80,
                "HTTPSPort": 443,
                "OriginProtocolPolicy": policy,
                "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
            },
        }]},
        "DefaultCacheBehavior": {
            "TargetOriginId": "o1",
            "ViewerProtocolPolicy": "https-only",
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
        },
    }


def test_cf_doh_atma_live_and_evaluator() -> None:
    rep = mod_atma.audit_domains_atma(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["atma_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_atma.evaluate_atma_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 34, "data": "atma"}]},
    )
    assert flagged["atma_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_cloudfront_origin_protocol_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        cf = boto3.client("cloudfront", region_name="us-east-1")
        cf.create_distribution(DistributionConfig=_dist_config("http", "http-only"))
        cf.create_distribution(DistributionConfig=_dist_config("https", "https-only"))
        rep = mod_cf.audit_aws_cloudfront_origin_protocol(cf)
        assert rep["mode"] == "sandbox"
        assert rep["distribution_count"] == 2
        assert rep["http_only_count"] == 1
        assert rep["high_risk_count"] == 1
        risks = sorted(r["risk_level"] for r in rep["results"])
        assert risks == ["high", "pass"]


def test_aws_backup_vault_kms_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        backup = boto3.client("backup", region_name="us-east-1")
        backup.create_backup_vault(BackupVaultName="vault-cmk", EncryptionKeyArn="arn:aws:kms:us-east-1:123456789012:key/example")
        backup.create_backup_vault(BackupVaultName="vault-default")
        rep = mod_kms.audit_aws_backup_vault_kms(backup)
        assert rep["mode"] == "sandbox"
        assert rep["vault_count"] == 2
        assert rep["missing_cmk_count"] == 1
        by_name = {r["vault_name"]: r for r in rep["results"]}
        assert by_name["vault-cmk"]["customer_managed_key"] is True
        assert by_name["vault-cmk"]["risk_level"] == "pass"
        assert by_name["vault-default"]["risk_level"] == "medium"


def test_aws_datasync_verify_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ds = boto3.client("datasync", region_name="us-east-1")
        role = "arn:aws:iam::123456789012:role/datasync"
        src = ds.create_location_s3(S3BucketArn="arn:aws:s3:::example-src", S3Config={"BucketAccessRoleArn": role})["LocationArn"]
        dst = ds.create_location_s3(S3BucketArn="arn:aws:s3:::example-dst", S3Config={"BucketAccessRoleArn": role})["LocationArn"]
        ds.create_task(SourceLocationArn=src, DestinationLocationArn=dst, Options={"VerifyMode": "NONE"})
        ds.create_task(SourceLocationArn=src, DestinationLocationArn=dst, Options={"VerifyMode": "POINT_IN_TIME_CONSISTENT"})
        rep = mod_ds.audit_aws_datasync_verify(ds)
        assert rep["mode"] == "sandbox"
        assert rep["task_count"] == 2
        assert rep["unverified_count"] == 1
        modes = sorted(r["verify_mode"] for r in rep["results"])
        assert modes == ["NONE", "POINT_IN_TIME_CONSISTENT"]
        by_mode = {r["verify_mode"]: r for r in rep["results"]}
        assert by_mode["NONE"]["risk_level"] == "medium"
        assert by_mode["POINT_IN_TIME_CONSISTENT"]["risk_level"] == "pass"


def test_v3960_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-atma/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-cloudfront-origin-protocol/audit", json={"distributions": [{"Id": "D1", "Origins": {"Items": [{"Id": "o1", "CustomOriginConfig": {"OriginProtocolPolicy": "http-only"}}]}}]})
    assert r2.status_code == 200 and r2.json()["high_risk_count"] == 1
    r3 = client.post("/api/v1/network/aws-backup-vault-kms/audit", json={"vaults": [{"BackupVaultName": "vault-default"}]})
    assert r3.status_code == 200 and r3.json()["missing_cmk_count"] == 1
    r4 = client.post("/api/v1/network/aws-datasync-verify/audit", json={"tasks": [{"TaskArn": "task", "Options": {"VerifyMode": "NONE"}}]})
    assert r4.status_code == 200 and r4.json()["unverified_count"] == 1
    for md_path in (
        "/network/cf-doh-atma/report.md",
        "/network/aws-cloudfront-origin-protocol/report.md",
        "/network/aws-backup-vault-kms/report.md",
        "/network/aws-datasync-verify/report.md",
    ):
        assert client.get(md_path).status_code == 200

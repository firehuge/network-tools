"""Tests for Firewall v3910 (FWV276A-FWV276D): live CF DoH MG + Moto sandbox AWS Synthetics, MediaPackage, CloudHSM."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_cloudhsm_fips_sim as mod_hsm,
    fw_enterprise_aws_mediapackage_drm_sim as mod_mp,
    fw_enterprise_aws_synthetics_canary_sim as mod_syn,
    fw_enterprise_cf_doh_mg_audit as mod_mg,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_mg, mod_syn, mod_mp, mod_hsm):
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


def test_cf_doh_mg_live_and_evaluator() -> None:
    rep = mod_mg.audit_domains_mg(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["mg_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_mg.evaluate_mg_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 8, "data": "member.example.org."}]},
    )
    assert flagged["mg_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_synthetics_canary_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        syn = boto3.client("synthetics", region_name="us-east-1")
        base = dict(
            ArtifactS3Location="s3://example-artifacts/canary",
            ExecutionRoleArn="arn:aws:iam::123456789012:role/canary-role",
            RuntimeVersion="syn-nodejs-puppeteer-6.2",
            Schedule={"Expression": "rate(5 minutes)"},
            Code={"Handler": "h.handler", "S3Bucket": "example-artifacts", "S3Key": "canary.zip"},
        )
        syn.create_canary(Name="canary-plain", **base)
        syn.create_canary(
            Name="canary-vpc", **base,
            VpcConfig={"SubnetIds": ["subnet-0123"], "SecurityGroupIds": ["sg-0123"]},
            ArtifactConfig={"S3Encryption": {"EncryptionMode": "SSE_KMS", "KmsKeyArn": "arn:aws:kms:us-east-1:123456789012:key/cmk-syn"}},
        )
        rep = mod_syn.audit_aws_synthetics_canaries(syn)
        assert rep["mode"] == "sandbox"
        assert rep["canary_count"] == 2
        assert rep["no_vpc_count"] == 1
        assert rep["high_risk_count"] == 1
        by_name = {r["canary_name"]: r for r in rep["results"]}
        assert by_name["canary-vpc"]["risk_level"] == "pass"


def test_aws_mediapackage_drm_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        mp = boto3.client("mediapackage", region_name="us-east-1")
        mp.create_channel(Id="chan1")
        mp.create_origin_endpoint(ChannelId="chan1", Id="ep-drm", HlsPackage={"Encryption": {"SpekeKeyProvider": {"RoleArn": "arn:aws:iam::123456789012:role/speke", "Url": "https://speke.example.org/copyProtection", "ResourceId": "r1", "SystemIds": ["81376844-f976-481e-a84e-cc25d39b0b33"]}}})
        mp.create_origin_endpoint(ChannelId="chan1", Id="ep-plain", HlsPackage={})
        rep = mod_mp.audit_aws_mediapackage_endpoints(mp)
        assert rep["mode"] == "sandbox"
        assert rep["endpoint_count"] == 2
        assert rep["unencrypted_count"] == 1
        by_id = {r["endpoint_id"]: r for r in rep["results"]}
        assert by_id["ep-drm"]["drm_encrypted"] is True
        assert by_id["ep-plain"]["risk_level"] == "medium"


def test_aws_cloudhsm_fips_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        hsm = boto3.client("cloudhsmv2", region_name="us-east-1")
        hsm.create_cluster(HsmType="hsm1.medium", SubnetIds=["subnet-0123", "subnet-0456"])
        hsm.create_cluster(HsmType="hsm2m.medium", SubnetIds=["subnet-0123", "subnet-0456"], Mode="FIPS")
        rep = mod_hsm.audit_aws_cloudhsm_clusters(hsm)
        assert rep["mode"] == "sandbox"
        assert rep["cluster_count"] == 2
        assert rep["non_fips_count"] == 1
        assert rep["high_risk_count"] == 1
        modes = sorted(r["fips_mode"] for r in rep["results"])
        assert modes == [False, True]


def test_v3910_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-mg/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-synthetics-canary/audit", json={"canaries": [{"Name": "c1"}]})
    assert r2.status_code == 200 and r2.json()["high_risk_count"] == 1
    r3 = client.post("/api/v1/network/aws-mediapackage-drm/audit", json={"endpoints": [{"Id": "ep1", "HlsPackage": {}}]})
    assert r3.status_code == 200 and r3.json()["unencrypted_count"] == 1
    r4 = client.post("/api/v1/network/aws-cloudhsm-fips/audit", json={"clusters": [{"ClusterId": "c1", "Mode": "NON_FIPS"}]})
    assert r4.status_code == 200 and r4.json()["high_risk_count"] == 1
    for md_path in (
        "/network/cf-doh-mg/report.md",
        "/network/aws-synthetics-canary/report.md",
        "/network/aws-mediapackage-drm/report.md",
        "/network/aws-cloudhsm-fips/report.md",
    ):
        assert client.get(md_path).status_code == 200

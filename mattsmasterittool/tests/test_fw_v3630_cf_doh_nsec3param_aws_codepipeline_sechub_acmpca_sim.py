"""Tests for Firewall v3630 (FWV248A-FWV248D):
- FWV248A: Live Cloudflare DoH NSEC3PARAM (RFC 5155 / RFC 9276) DNSSEC Auditor
- FWV248B: Moto sandbox AWS CodePipeline ArtifactStore KMS Encryption Auditor
- FWV248C: Moto sandbox AWS Security Hub Posture Auditor
- FWV248D: Moto sandbox AWS Private CA (ACM-PCA) Revocation & Key Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_acmpca_revocation_sim as fw248d,
    fw_enterprise_aws_codepipeline_artifact_kms_sim as fw248b,
    fw_enterprise_aws_securityhub_posture_sim as fw248c,
    fw_enterprise_cf_doh_nsec3param_dnssec_audit as fw248a,
)


class _DummyReq:
    def __init__(self, body: dict[str, Any]) -> None:
        self._body = body

    async def json(self) -> dict[str, Any]:
        return self._body


def _stub_apiq(monkeypatch: pytest.MonkeyPatch) -> None:
    existing = sys.modules.get("app.p4.apiq")
    if existing is not None:
        monkeypatch.setattr(existing, "authenticate", lambda req, scope: {"sub": "tester", "scope": scope})
        monkeypatch.setattr(existing, "allowed_orgs", lambda tok: ["org-1"])
    else:
        monkeypatch.setitem(
            sys.modules,
            "app.p4.apiq",
            types.SimpleNamespace(
                authenticate=lambda req, scope: {"sub": "tester", "scope": scope},
                allowed_orgs=lambda tok: ["org-1"],
            ),
        )


def test_fw248a_cf_doh_nsec3param_live_and_high_iter(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    bad = fw248a.evaluate_nsec3param_records(
        "example.com",
        {"AD": True, "Answer": [{"type": 51, "data": "1 0 150 AABBCC"}]},
    )
    assert bad["severity"] == "high"
    assert bad["high_iteration_records"] == 1
    assert bad["non_empty_salt_records"] == 1
    assert "NSEC3_NONZERO_ITERATIONS" in fw248a.render_markdown(bad)

    resp = asyncio.run(
        fw248a.api_audit_cf_doh_nsec3param(_DummyReq({"domain": "example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw248a.fetch_cf_doh_nsec3param("ietf.org", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw248a.evaluate_nsec3param_records("ietf.org", live["payload"])
        assert ev["dnssec_ad"] is True
    except OSError:
        pytest.skip("Offline environment")


def test_fw248b_codepipeline_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        role_arn = iam.create_role(
            RoleName="cp-role",
            AssumeRolePolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"Service": "codepipeline.amazonaws.com"}, "Action": "sts:AssumeRole"}],
            }),
        )["Role"]["Arn"]
        cp = boto3.client("codepipeline", region_name="us-east-1")
        cp.create_pipeline(pipeline={
            "name": "fw-pipe",
            "roleArn": role_arn,
            "artifactStore": {"type": "S3", "location": "example-artifacts"},
            "stages": [
                {"name": "Source", "actions": [{"name": "Src", "actionTypeId": {"category": "Source", "owner": "AWS", "provider": "S3", "version": "1"}, "outputArtifacts": [{"name": "SrcOut"}], "configuration": {"S3Bucket": "example-src", "S3ObjectKey": "app.zip"}}]},
                {"name": "Deploy", "actions": [{"name": "Dep", "actionTypeId": {"category": "Deploy", "owner": "AWS", "provider": "S3", "version": "1"}, "inputArtifacts": [{"name": "SrcOut"}], "configuration": {"BucketName": "example-dst"}}]},
            ],
        })
        rep = fw248b.collect_codepipeline_from_boto3(cp, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["no_cmk_pipelines"] == 1
        assert "CODEPIPELINE_NO_KMS_CMK" in fw248b.render_markdown(rep)

    resp = asyncio.run(
        fw248b.api_audit_codepipeline(
            _DummyReq({"region": "us-east-1", "pipelines": [{"name": "ok", "artifactStore": {"type": "S3", "location": "b", "encryptionKey": {"id": "arn:aws:kms:us-east-1:111122223333:key/abc", "type": "KMS"}}}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw248c_securityhub_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        sh = boto3.client("securityhub", region_name="us-east-1")
        rep_off = fw248c.collect_securityhub_from_boto3(sh, region="us-east-1")
        assert rep_off["verification_tier"] == "sandbox"
        assert rep_off["severity"] == "high"
        assert "SECURITYHUB_DISABLED" in fw248c.render_markdown(rep_off)

        sh.enable_security_hub(EnableDefaultStandards=False)
        rep_on = fw248c.collect_securityhub_from_boto3(sh, region="us-east-1")
        assert rep_on["hub_enabled"] is True
        assert rep_on["severity"] == "pass"

    resp = asyncio.run(
        fw248c.api_audit_securityhub(_DummyReq({"region": "us-east-1", "hub": {"HubArn": "arn:aws:securityhub:us-east-1:111122223333:hub/default", "AutoEnableControls": True, "ControlFindingGenerator": "SECURITY_CONTROL"}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw248d_acmpca_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        pca = boto3.client("acm-pca", region_name="us-east-1")
        pca.create_certificate_authority(
            CertificateAuthorityConfiguration={"KeyAlgorithm": "RSA_2048", "SigningAlgorithm": "SHA256WITHRSA", "Subject": {"CommonName": "example.com"}},
            CertificateAuthorityType="ROOT",
        )
        rep = fw248d.collect_acmpca_from_boto3(pca, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["no_revocation_cas"] == 1
        assert "ACMPCA_REVOCATION_DISABLED" in fw248d.render_markdown(rep)

    resp = asyncio.run(
        fw248d.api_audit_acmpca(
            _DummyReq({"region": "us-east-1", "cas": [{"Arn": "arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/abc", "CertificateAuthorityConfiguration": {"KeyAlgorithm": "EC_secp384r1"}, "RevocationConfiguration": {"CrlConfiguration": {"Enabled": True}}}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

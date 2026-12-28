"""Tests for Firewall v3590 (FWV244A-FWV244D):
- FWV244A: Live Cloudflare DoH CERT (RFC 4398) PKI Record Auditor
- FWV244B: Moto sandbox AWS S3 Glacier Vault Lock & Policy Auditor
- FWV244C: Moto sandbox AWS EMR Cluster Security Configuration Auditor
- FWV244D: Moto sandbox AWS CodeBuild Privileged Mode & Encryption Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_codebuild_perimeter_sim as fw244d,
    fw_enterprise_aws_emr_cluster_security_sim as fw244c,
    fw_enterprise_aws_glacier_vault_lock_sim as fw244b,
    fw_enterprise_cf_doh_cert_pki_record_audit as fw244a,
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


def test_fw244a_cf_doh_cert_live_and_weak_alg(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    weak = fw244a.evaluate_cert_records(
        "example.com",
        {"AD": False, "Answer": [{"type": 37, "data": "PKIX 12345 RSASHA1 AAAA"}]},
    )
    assert weak["severity"] == "high"
    assert weak["weak_alg_certs"] == 1
    assert "CERT_WEAK_ALGORITHM" in fw244a.render_markdown(weak)

    resp = asyncio.run(
        fw244a.api_audit_cf_doh_cert(_DummyReq({"domain": "example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw244a.fetch_cf_doh_cert("cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw244a.evaluate_cert_records("cloudflare.com", live["payload"])
        assert ev["weak_alg_certs"] == 0
    except OSError:
        pytest.skip("Offline environment")


def test_fw244b_glacier_vault_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        gl = boto3.client("glacier", region_name="us-east-1")
        gl.create_vault(vaultName="fw-archive")
        rep = fw244b.collect_glacier_from_boto3(gl, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["unlocked_vaults"] == 1
        assert "GLACIER_VAULT_UNLOCKED" in fw244b.render_markdown(rep)

    resp = asyncio.run(
        fw244b.api_audit_glacier_perimeter(
            _DummyReq({"region": "us-east-1", "vaults": [{"VaultName": "ok", "LockState": "Locked"}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw244c_emr_cluster_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        emr = boto3.client("emr", region_name="us-east-1")
        emr.run_job_flow(
            Name="fw-analytics",
            Instances={"InstanceCount": 1, "MasterInstanceType": "m5.xlarge", "SlaveInstanceType": "m5.xlarge"},
        )
        rep = fw244c.collect_emr_from_boto3(emr, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["missing_security_config"] == 1
        assert "EMR_NO_SECURITY_CONFIGURATION" in fw244c.render_markdown(rep)

    resp = asyncio.run(
        fw244c.api_audit_emr_perimeter(
            _DummyReq({"region": "us-east-1", "clusters": [{"Name": "ok", "SecurityConfiguration": "sec-cfg", "LogUri": "s3://logs/emr"}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw244d_codebuild_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        cb = boto3.client("codebuild", region_name="us-east-1")
        cb.create_project(
            name="fw-ci-build",
            source={"type": "GITHUB", "location": "https://github.com/example/repo"},
            artifacts={"type": "NO_ARTIFACTS"},
            environment={"type": "LINUX_CONTAINER", "image": "aws/codebuild/standard:7.0", "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": True},
            serviceRole="arn:aws:iam::123456789012:role/cb-role",
        )
        rep = fw244d.collect_codebuild_from_boto3(cb, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["privileged_projects"] == 1
        assert rep["default_kms_projects"] == 1
        assert rep["unlogged_projects"] == 1
        assert "CODEBUILD_PRIVILEGED_MODE" in fw244d.render_markdown(rep)

    resp = asyncio.run(
        fw244d.api_audit_codebuild_perimeter(
            _DummyReq({
                "region": "us-east-1",
                "projects": [{
                    "name": "ok",
                    "environment": {"privilegedMode": False},
                    "encryptionKey": "arn:aws:kms:us-east-1:111122223333:key/abc",
                    "logsConfig": {"cloudWatchLogs": {"status": "ENABLED"}},
                }],
            })
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

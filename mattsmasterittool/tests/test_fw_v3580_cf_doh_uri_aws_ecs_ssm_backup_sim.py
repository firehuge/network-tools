"""Tests for Firewall v3580 (FWV243A-FWV243D):
- FWV243A: Live Cloudflare DoH URI (RFC 7553) Edge Service-Discovery Auditor
- FWV243B: Moto sandbox AWS ECS Cluster & Task Definition Perimeter Auditor
- FWV243C: Moto sandbox AWS SSM Parameter Store Encryption Auditor
- FWV243D: Moto sandbox AWS Backup Vault Encryption & Lock Auditor
"""
from __future__ import annotations

import asyncio
import json
import sys
import types
from typing import Any

import pytest

from app.p4 import (
    fw_enterprise_aws_ecs_task_perimeter_sim as fw243b,
    fw_enterprise_aws_glacier_backup_vault_sim as fw243d,
    fw_enterprise_aws_ssm_param_perimeter_sim as fw243c,
    fw_enterprise_cf_doh_uri_service_audit as fw243a,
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


def test_fw243a_cf_doh_uri_live_and_plaintext(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    bad = fw243a.evaluate_uri_records(
        "_ftp._tcp.example.com",
        {"AD": False, "Answer": [{"type": 256, "data": '10 1 "ftp://files.example.com/public"'}]},
    )
    assert bad["severity"] == "high"
    assert bad["insecure_uri_count"] == 1
    assert "URI_PLAINTEXT_SCHEME" in fw243a.render_markdown(bad)

    resp = asyncio.run(
        fw243a.api_audit_cf_doh_uri(_DummyReq({"qname": "_https._tcp.example.org", "doh_payload": {"AD": True, "Answer": []}}))
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

    try:
        live = fw243a.fetch_cf_doh_uri("_ftp._tcp.cloudflare.com", timeout=6.0)
        assert live["http_status"] == 200
        ev = fw243a.evaluate_uri_records("_ftp._tcp.cloudflare.com", live["payload"])
        assert ev["insecure_uri_count"] == 0
    except OSError:
        pytest.skip("Offline environment")


def test_fw243b_ecs_task_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ecs = boto3.client("ecs", region_name="us-east-1")
        ecs.register_task_definition(
            family="fw-proxy",
            networkMode="host",
            containerDefinitions=[{
                "name": "proxy",
                "image": "nginx:1.27",
                "memory": 256,
                "privileged": True,
                "environment": [{"name": "API_TOKEN", "value": "placeholder"}],
            }],
        )
        rep = fw243b.collect_ecs_from_boto3(ecs, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "critical"
        assert rep["host_network_tasks"] == 1
        assert rep["privileged_containers"] == 1
        assert rep["plaintext_secret_envs"] == 1
        assert "ECS_PRIVILEGED_CONTAINER" in fw243b.render_markdown(rep)

    resp = asyncio.run(fw243b.api_audit_ecs_perimeter(_DummyReq({"region": "us-east-1", "task_definitions": []})))
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw243c_ssm_param_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ssm = boto3.client("ssm", region_name="us-east-1")
        ssm.put_parameter(Name="/fw/db_password", Value="placeholder", Type="String")
        rep = fw243c.collect_ssm_from_boto3(ssm, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "critical"
        assert rep["plaintext_secret_params"] == 1
        assert "SSM_SENSITIVE_PLAINTEXT_STRING" in fw243c.render_markdown(rep)

    resp = asyncio.run(
        fw243c.api_audit_ssm_perimeter(
            _DummyReq({"region": "us-east-1", "parameters": [{"Name": "/fw/db_password", "Type": "SecureString", "KeyId": "arn:aws:kms:us-east-1:111122223333:key/abc"}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"


def test_fw243d_backup_vault_moto_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_apiq(monkeypatch)
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        bk = boto3.client("backup", region_name="us-east-1")
        bk.create_backup_vault(BackupVaultName="fw-vault")
        rep = fw243d.collect_backup_vaults_from_boto3(bk, region="us-east-1")
        assert rep["verification_tier"] == "sandbox"
        assert rep["severity"] == "high"
        assert rep["unencrypted_vaults"] == 1
        assert rep["unlocked_vaults"] == 1
        assert "BACKUP_VAULT_UNLOCKED" in fw243d.render_markdown(rep)

    resp = asyncio.run(
        fw243d.api_audit_backup_vault_perimeter(
            _DummyReq({"region": "us-east-1", "vaults": [{"BackupVaultName": "ok", "EncryptionKeyArn": "arn:aws:kms:us-east-1:111122223333:key/abc", "Locked": True}]})
        )
    )
    assert resp.status_code == 200
    assert json.loads(resp.body)["severity"] == "pass"

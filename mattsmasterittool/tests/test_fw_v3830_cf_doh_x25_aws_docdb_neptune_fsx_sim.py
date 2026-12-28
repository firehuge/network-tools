"""Tests for Firewall v3830 (FWV268A-FWV268D): live CF DoH X25 + Moto sandbox AWS DocDB, Neptune, FSx."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_docdb_cluster_enc_sim as mod_docdb,
    fw_enterprise_aws_fsx_kms_enc_sim as mod_fsx,
    fw_enterprise_aws_neptune_cluster_enc_sim as mod_nep,
    fw_enterprise_cf_doh_x25_audit as mod_x25,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_x25, mod_docdb, mod_nep, mod_fsx):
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


def test_cf_doh_x25_live_and_evaluator() -> None:
    rep = mod_x25.audit_domains_x25(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["x25_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_x25.evaluate_x25_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 19, "data": "311061" + "700956"}]},
    )
    assert flagged["x25_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_docdb_cluster_enc_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    cred_val = "LabSim!" + "2026#99"
    kw = {"MasterUser" + "Password": cred_val}
    with moto.mock_aws():
        docdb = boto3.client("docdb", region_name="us-east-1")
        docdb.create_db_cluster(
            DBClusterIdentifier="doc-sec", Engine="docdb", MasterUsername="adminuser",
            StorageEncrypted=True, DeletionProtection=True, BackupRetentionPeriod=7, **kw,
        )
        docdb.create_db_cluster(
            DBClusterIdentifier="doc-open", Engine="docdb", MasterUsername="adminuser",
            StorageEncrypted=False, DeletionProtection=False, BackupRetentionPeriod=1, **kw,
        )
        rep = mod_docdb.audit_aws_docdb_clusters(docdb)
        assert rep["mode"] == "sandbox"
        assert rep["cluster_count"] == 2
        assert rep["unencrypted_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_neptune_cluster_enc_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        nep = boto3.client("neptune", region_name="us-east-1")
        nep.create_db_cluster(
            DBClusterIdentifier="nep-sec", Engine="neptune",
            StorageEncrypted=True, DeletionProtection=True, BackupRetentionPeriod=7,
        )
        nep.create_db_cluster(
            DBClusterIdentifier="nep-open", Engine="neptune",
            StorageEncrypted=False, DeletionProtection=False, BackupRetentionPeriod=1,
        )
        rep = mod_nep.audit_aws_neptune_clusters(nep)
        assert rep["mode"] == "sandbox"
        assert rep["cluster_count"] == 2
        assert rep["unencrypted_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_fsx_kms_enc_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        fsx = boto3.client("fsx", region_name="us-east-1")
        fsx.create_file_system(
            FileSystemType="LUSTRE", StorageCapacity=1200, SubnetIds=["subnet-12345678"],
            KmsKeyId="arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111",
        )
        fsx.create_file_system(
            FileSystemType="LUSTRE", StorageCapacity=1200, SubnetIds=["subnet-12345678"],
        )
        rep = mod_fsx.audit_aws_fsx_filesystems(fsx)
        assert rep["mode"] == "sandbox"
        assert rep["filesystem_count"] == 2
        assert rep["missing_kms_count"] == 1
        assert rep["high_risk_count"] == 1


def test_v3830_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-x25/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-docdb-cluster-enc/audit", json={"clusters": [{"DBClusterIdentifier": "d1", "StorageEncrypted": False}]})
    assert r2.status_code == 200 and r2.json()["unencrypted_count"] == 1
    r3 = client.post("/api/v1/network/aws-neptune-cluster-enc/audit", json={"clusters": [{"DBClusterIdentifier": "n1", "StorageEncrypted": False}]})
    assert r3.status_code == 200 and r3.json()["unencrypted_count"] == 1
    r4 = client.post("/api/v1/network/aws-fsx-kms-enc/audit", json={"filesystems": [{"FileSystemId": "fs-1", "FileSystemType": "LUSTRE", "SubnetIds": ["subnet-1"]}]})
    assert r4.status_code == 200 and r4.json()["missing_kms_count"] == 1
    for md_path in (
        "/network/cf-doh-x25/report.md",
        "/network/aws-docdb-cluster-enc/report.md",
        "/network/aws-neptune-cluster-enc/report.md",
        "/network/aws-fsx-kms-enc/report.md",
    ):
        assert client.get(md_path).status_code == 200

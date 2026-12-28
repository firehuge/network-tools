"""Tests for Firewall v3870 (FWV272A-FWV272D): live CF DoH NULL + Moto sandbox AWS MemoryDB, Timestream, Lake Formation."""
from __future__ import annotations

import sys
import types
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.p4 import (
    fw_enterprise_aws_lakeformation_defaults_sim as mod_lf,
    fw_enterprise_aws_memorydb_tls_snapshot_sim as mod_mdb,
    fw_enterprise_aws_timestream_kms_sim as mod_ts,
    fw_enterprise_cf_doh_null_audit as mod_null,
)


def _client_with_stub_auth(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    app = FastAPI()
    for mod in (mod_null, mod_mdb, mod_ts, mod_lf):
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


def test_cf_doh_null_live_and_evaluator() -> None:
    rep = mod_null.audit_domains_null(["cloudflare.com"])
    assert rep["mode"] == "live-public-api"
    assert rep["domain_count"] == 1
    assert rep["results"][0]["dns_status"] == 0
    assert rep["results"][0]["dnssec_ad"] is True
    assert rep["results"][0]["null_record_count"] == 0
    assert rep["results"][0]["risk_level"] == "pass"

    flagged = mod_null.evaluate_null_response(
        "legacy.example.org",
        {"Status": 0, "AD": False, "Answer": [{"name": "legacy.example.org.", "type": 10, "data": "\\# 4 00000000"}]},
    )
    assert flagged["null_record_count"] == 1
    assert flagged["risk_level"] == "high"


def test_aws_memorydb_tls_snapshot_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        mdb = boto3.client("memorydb", region_name="us-east-1")
        mdb.create_cluster(ClusterName="cache-good", NodeType="db.t4g.small", ACLName="app-acl", TLSEnabled=True, SnapshotRetentionLimit=7)
        mdb.create_cluster(ClusterName="cache-bad", NodeType="db.t4g.small", ACLName="open-access", TLSEnabled=False)
        rep = mod_mdb.audit_aws_memorydb_clusters(mdb)
        assert rep["mode"] == "sandbox"
        assert rep["cluster_count"] == 2
        assert rep["tls_disabled_count"] == 1
        assert rep["high_risk_count"] == 1


def test_aws_timestream_kms_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        ts = boto3.client("timestream-write", region_name="us-east-1")
        ts.create_database(DatabaseName="dbcmk", KmsKeyId="arn:aws:kms:us-east-1:123456789012:key/cmk-ts")
        ts.create_database(DatabaseName="dbdef")
        rep = mod_ts.audit_aws_timestream_databases(ts)
        assert rep["mode"] == "sandbox"
        assert rep["database_count"] == 2
        assert rep["default_key_count"] == 1
        by_name = {r["database_name"]: r for r in rep["results"]}
        assert by_name["dbcmk"]["customer_managed_kms"] is True
        assert by_name["dbdef"]["risk_level"] == "medium"


def test_aws_lakeformation_defaults_moto_sandbox() -> None:
    moto = pytest.importorskip("moto")
    import boto3

    with moto.mock_aws():
        lf = boto3.client("lakeformation", region_name="us-east-1")
        rep = mod_lf.audit_aws_lakeformation_settings(lf)
        assert rep["mode"] == "sandbox"
        assert rep["iam_allowed_count"] == 1
        assert rep["high_risk_count"] == 1
        lf.put_data_lake_settings(DataLakeSettings={
            "DataLakeAdmins": [{"DataLakePrincipalIdentifier": "arn:aws:iam::123456789012:role/lake-admin"}],
            "CreateDatabaseDefaultPermissions": [],
            "CreateTableDefaultPermissions": [],
        })
        fixed = mod_lf.audit_aws_lakeformation_settings(lf)
        assert fixed["iam_allowed_count"] == 0
        assert fixed["results"][0]["risk_level"] == "pass"


def test_v3870_api_and_markdown_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    client = _client_with_stub_auth(monkeypatch)
    r1 = client.post("/api/v1/network/cf-doh-null/audit", json={"responses": [{"domain": "example.org", "response": {"Status": 0, "AD": True, "Answer": []}}]})
    assert r1.status_code == 200 and r1.json()["high_risk_count"] == 0
    r2 = client.post("/api/v1/network/aws-memorydb-tls-snapshot/audit", json={"clusters": [{"Name": "c1", "TLSEnabled": False, "SnapshotRetentionLimit": 0, "ACLName": "open-access"}]})
    assert r2.status_code == 200 and r2.json()["high_risk_count"] == 1
    r3 = client.post("/api/v1/network/aws-timestream-kms/audit", json={"databases": [{"DatabaseName": "dbdef", "KmsKeyId": "arn:aws:kms:us-east-1:123456789012:key/default_key"}]})
    assert r3.status_code == 200 and r3.json()["default_key_count"] == 1
    r4 = client.post("/api/v1/network/aws-lakeformation-defaults/audit", json={"settings": {"DataLakeAdmins": [], "CreateDatabaseDefaultPermissions": [{"Principal": {"DataLakePrincipalIdentifier": "IAM_ALLOWED_PRINCIPALS"}, "Permissions": ["ALL"]}]}})
    assert r4.status_code == 200 and r4.json()["high_risk_count"] == 1
    for md_path in (
        "/network/cf-doh-null/report.md",
        "/network/aws-memorydb-tls-snapshot/report.md",
        "/network/aws-timestream-kms/report.md",
        "/network/aws-lakeformation-defaults/report.md",
    ):
        assert client.get(md_path).status_code == 200

"""v3380: Live zero-key Clojars auditor + Moto AWS Secrets Manager/SSM/DynamoDB posture gate."""

import pytest

from app.p4.patching import (
    audit_aws_secrets_ssm_dynamodb_server_posture,
    audit_server_clojars_artifacts_drift,
    fetch_clojars_artifact_metadata,
)


def test_clojars_validation_rejects_bad_coords():
    with pytest.raises(ValueError):
        fetch_clojars_artifact_metadata("../evil", "ring-core")
    with pytest.raises(ValueError):
        fetch_clojars_artifact_metadata("ring", "ring/../../etc")


def test_clojars_live_zero_key_fetch_ring_core():
    meta = fetch_clojars_artifact_metadata("ring", "ring-core")
    assert meta["schema"] == "mmit.server.clojars_metadata.v1"
    assert meta["group_name"] == "ring"
    assert meta["artifact_name"] == "ring-core"
    assert meta["latest_release"]
    assert meta["downloads"] > 1000000


def test_clojars_drift_scoring():
    upstream = {
        "ring/ring-core": {"latest_release": "2.1.0"},
        "hiccup/hiccup": {"latest_release": "2.0.0"},
    }
    res = audit_server_clojars_artifacts_drift(
        [
            {"host": "192.0.2.20", "artifact": "ring/ring-core", "version": "2.1.0"},
            {"host": "192.0.2.21", "artifact": "ring/ring-core", "version": "1.15.6"},
            {"host": "192.0.2.22", "artifact": "hiccup/hiccup", "version": "2.0.0-SNAPSHOT"},
            {"host": "192.0.2.23", "artifact": "unknown/lib", "version": "0.1.0"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.clojars_drift.v1"
    assert res["artifacts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert {
        "major_clojars_artifact_drift",
        "clojars_snapshot_or_prerelease_deployed",
        "clojars_metadata_missing",
    }.issubset(types)


def test_moto_aws_secrets_ssm_dynamodb_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        sm = boto3.client("secretsmanager", region_name="us-east-1")
        ssm = boto3.client("ssm", region_name="us-east-1")
        ddb = boto3.client("dynamodb", region_name="us-east-1")

        # Secret without rotation enabled
        sm.create_secret(Name="prod/srv/db-cred", SecretString="placeholder-sim-only")

        # SSM: 1 hardened SecureString + 1 plaintext sensitive String
        ssm.put_parameter(Name="/prod/srv/api_token", Value="sim-secret-val", Type="SecureString")
        ssm.put_parameter(Name="/prod/srv/db_password", Value="sim-plain-val", Type="String")

        # DynamoDB: 1 table without SSE or PITR + 1 hardened table with SSE + PITR
        ddb.create_table(
            TableName="srv-sessions-unhardened",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        ddb.create_table(
            TableName="srv-sessions-hardened",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
            SSESpecification={"Enabled": True, "SSEType": "KMS"},
        )
        ddb.update_continuous_backups(
            TableName="srv-sessions-hardened",
            PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
        )

        report = audit_aws_secrets_ssm_dynamodb_server_posture(
            secrets_client=sm,
            ssm_client=ssm,
            dynamodb_client=ddb,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_secrets_ssm_dynamodb_posture.v1"
        assert report["secrets_checked"] == 1
        assert report["params_checked"] == 2
        assert report["tables_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_secretsmanager_rotation_disabled",
            "aws_ssm_sensitive_param_plaintext",
            "aws_dynamodb_sse_disabled",
            "aws_dynamodb_pitr_disabled",
        }
        assert report["score"] < 40

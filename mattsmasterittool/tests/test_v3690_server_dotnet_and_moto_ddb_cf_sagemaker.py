import pytest

from app.p4.sbom import (
    audit_aws_ddb_pitr_cloudfront_sagemaker_posture,
    audit_dotnet_server_fleet_lifecycle,
    fetch_dotnet_releases_index,
)


def _cf_config(ref: str, viewer_policy: str, logging_enabled: bool) -> dict:
    return {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": True,
        "Origins": {
            "Quantity": 1,
            "Items": [{
                "Id": "o1",
                "DomainName": "origin.example.com",
                "CustomOriginConfig": {
                    "HTTPPort": 80,
                    "HTTPSPort": 443,
                    "OriginProtocolPolicy": "https-only",
                },
            }],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "o1",
            "ViewerProtocolPolicy": viewer_policy,
            "TrustedSigners": {"Enabled": False, "Quantity": 0},
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
            "MinTTL": 0,
        },
        "Logging": {
            "Enabled": logging_enabled,
            "IncludeCookies": False,
            "Bucket": "srv-cf-logs.s3.amazonaws.com" if logging_enabled else "",
            "Prefix": "cf/" if logging_enabled else "",
        },
    }


def test_live_dotnet_releases_index():
    res = fetch_dotnet_releases_index()
    assert res["schema"] == "mmit.server.dotnet_releases_index.v1"
    assert res["channel_count"] >= 8
    assert len(res["active_lts_channels"]) >= 1


def test_dotnet_server_fleet_lifecycle_scoring():
    by_channel = {
        "10.0": {"channel": "10.0", "release_type": "lts", "support_phase": "active", "latest_release": "10.0.16", "eol_date": "2028-11-14"},
        "12.0": {"channel": "12.0", "release_type": "lts", "support_phase": "preview", "latest_release": "12.0.0-preview.1", "eol_date": ""},
        "8.0": {"channel": "8.0", "release_type": "lts", "support_phase": "eol", "latest_release": "8.0.34", "eol_date": "2026-11-10"},
    }
    rep = audit_dotnet_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "10.0.16"},
            {"host": "192.0.2.11", "installed_version": "10.0.4"},
            {"host": "192.0.2.12", "installed_version": "12.0.0-preview.1"},
            {"host": "192.0.2.13", "installed_version": "8.0.34"},
            {"host": "192.0.2.14", "installed_version": "5.0.17"},
        ],
        by_channel=by_channel,
    )
    assert rep["schema"] == "mmit.server.dotnet_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 5
    types = {f["type"] for f in rep["findings"]}
    assert "dotnet_patch_drift" in types
    assert "dotnet_preview_in_production" in types
    assert "dotnet_eol_channel" in types
    assert "dotnet_eol_or_unknown_channel" in types
    assert rep["grade"] == "F"


def test_moto_aws_ddb_cf_sagemaker_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        cf = boto3.client("cloudfront", region_name="us-east-1")
        sm = boto3.client("sagemaker", region_name="us-east-1")

        ddb.create_table(
            TableName="srv-tbl-open",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        cf.create_distribution(DistributionConfig=_cf_config("srv-cf-open", "allow-all", False))
        sm.create_notebook_instance(
            NotebookInstanceName="srv-nb-open",
            InstanceType="ml.t3.medium",
            RoleArn="arn:aws:iam::123456789012:role/srv-sm",
            DirectInternetAccess="Enabled",
            RootAccess="Enabled",
        )

        rep = audit_aws_ddb_pitr_cloudfront_sagemaker_posture(
            dynamodb_client=ddb,
            cloudfront_client=cf,
            sagemaker_client=sm,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_ddb_pitr_cf_sagemaker_posture.v1"
        assert rep["tables_checked"] == 1
        assert rep["distributions_checked"] == 1
        assert rep["notebooks_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_dynamodb_pitr_disabled" in types
        assert "aws_dynamodb_deletion_protection_disabled" in types
        assert "aws_cloudfront_allows_http" in types
        assert "aws_cloudfront_logging_disabled" in types
        assert "aws_sagemaker_direct_internet_enabled" in types
        assert "aws_sagemaker_root_access_enabled" in types
        assert "aws_sagemaker_no_kms_encryption" in types
        assert rep["score"] < 30


def test_moto_aws_ddb_cf_sagemaker_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ddb = boto3.client("dynamodb", region_name="us-east-1")
        cf = boto3.client("cloudfront", region_name="us-east-1")
        sm = boto3.client("sagemaker", region_name="us-east-1")

        ddb.create_table(
            TableName="srv-tbl-hardened",
            KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
            AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
            DeletionProtectionEnabled=True,
        )
        ddb.update_continuous_backups(
            TableName="srv-tbl-hardened",
            PointInTimeRecoverySpecification={"PointInTimeRecoveryEnabled": True},
        )
        cf.create_distribution(DistributionConfig=_cf_config("srv-cf-hardened", "redirect-to-https", True))
        sm.create_notebook_instance(
            NotebookInstanceName="srv-nb-hardened",
            InstanceType="ml.t3.medium",
            RoleArn="arn:aws:iam::123456789012:role/srv-sm",
            DirectInternetAccess="Disabled",
            RootAccess="Disabled",
            KmsKeyId="arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
        )

        rep = audit_aws_ddb_pitr_cloudfront_sagemaker_posture(
            dynamodb_client=ddb,
            cloudfront_client=cf,
            sagemaker_client=sm,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []

"""v3400: Live zero-key endoflife.date v1 OS/runtime auditor + Moto AWS Logs/SNS/EFS posture gate."""

import pytest

from app.p4.patching import (
    audit_aws_logs_sns_efs_server_posture,
    audit_server_os_runtime_eol_posture,
    fetch_endoflife_product_cycles,
)


def test_endoflife_validation_rejects_bad_slugs():
    with pytest.raises(ValueError):
        fetch_endoflife_product_cycles("../etc/passwd")
    with pytest.raises(ValueError):
        fetch_endoflife_product_cycles("ubuntu/../../evil")


def test_endoflife_live_zero_key_fetch_ubuntu():
    meta = fetch_endoflife_product_cycles("ubuntu")
    assert meta["schema"] == "mmit.server.endoflife_cycles.v1"
    assert meta["product"] == "ubuntu"
    assert meta["cycle_count"] >= 20
    assert "24.04" in meta["cycles"]
    assert meta["cycles"]["24.04"]["lts"] is True


def test_endoflife_posture_scoring():
    upstream = {
        "ubuntu": {
            "cycles": {
                "24.04": {"eol": "2029-05-31", "lts": True},
                "22.04": {"eol": "2027-04-01", "lts": True},
                "20.04": {"eol": "2025-05-31", "lts": True},
            }
        }
    }
    res = audit_server_os_runtime_eol_posture(
        [
            {"host": "192.0.2.40", "product": "ubuntu", "cycle": "24.04"},
            {"host": "192.0.2.41", "product": "ubuntu", "cycle": "22.04"},
            {"host": "192.0.2.42", "product": "ubuntu", "cycle": "20.04"},
            {"host": "192.0.2.43", "product": "ubuntu", "cycle": "14.99"},
            {"host": "192.0.2.44", "product": "unknown-os", "cycle": "1.0"},
        ],
        upstream,
        as_of_date="2026-12-28",
        warn_within_days=180,
    )
    assert res["schema"] == "mmit.server.endoflife_posture.v1"
    assert res["assets_audited"] == 5
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "server_os_or_runtime_eol_approaching",
        "server_os_or_runtime_eol_reached",
        "eol_cycle_unknown",
        "eol_product_metadata_missing",
    }


def test_moto_aws_logs_sns_efs_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        kms = boto3.client("kms", region_name="us-east-1")
        key_arn = kms.create_key(Description="sim-key")["KeyMetadata"]["Arn"]

        logs = boto3.client("logs", region_name="us-east-1")
        logs.create_log_group(logGroupName="/srv/unhardened")
        logs.create_log_group(logGroupName="/srv/hardened", kmsKeyId=key_arn)
        logs.put_retention_policy(logGroupName="/srv/hardened", retentionInDays=90)

        sns = boto3.client("sns", region_name="us-east-1")
        sns.create_topic(Name="srv-alerts-plain")
        sns.create_topic(Name="srv-alerts-kms", Attributes={"KmsMasterKeyId": key_arn})

        efs = boto3.client("efs", region_name="us-east-1")
        efs.create_file_system(CreationToken="tok-plain", Encrypted=False)
        efs.create_file_system(CreationToken="tok-enc", Encrypted=True)

        report = audit_aws_logs_sns_efs_server_posture(
            logs_client=logs,
            sns_client=sns,
            efs_client=efs,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_logs_sns_efs_posture.v1"
        assert report["log_groups_checked"] == 2
        assert report["topics_checked"] == 2
        assert report["efs_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_cwlogs_retention_unset",
            "aws_cwlogs_kms_unencrypted",
            "aws_sns_topic_unencrypted",
            "aws_efs_filesystem_unencrypted",
        }
        assert report["score"] == 38
        assert report["grade"] == "F"

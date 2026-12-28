import json

import pytest

from app.p4.sbom import (
    audit_aws_ami_rdssnap_snspol_posture,
    audit_rhel_server_fleet_lifecycle,
    fetch_rhel_release_lifecycle,
)


def test_live_rhel_release_lifecycle():
    res = fetch_rhel_release_lifecycle()
    assert res["schema"] == "mmit.server.rhel_release_lifecycle.v1"
    assert res["cycle_count"] >= 4
    assert "9" in res["by_cycle"]


def test_rhel_server_fleet_lifecycle_scoring():
    by_cycle = {
        "10": {"cycle": "10", "eol": "2035-05-31", "eol_flag": False, "latest": "10.3"},
        "9": {"cycle": "9", "eol": "2032-05-31", "eol_flag": False, "latest": "9.9"},
        "7": {"cycle": "7", "eol": "2024-06-30", "eol_flag": False, "latest": "7.9"},
    }
    rep = audit_rhel_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "9.9"},
            {"host": "192.0.2.11", "installed_version": "9.4"},
            {"host": "192.0.2.12", "installed_version": "7.9"},
            {"host": "192.0.2.13", "installed_version": "5.11"},
        ],
        by_cycle=by_cycle,
        as_of_date="2026-12-28",
    )
    assert rep["schema"] == "mmit.server.rhel_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert "rhel_minor_release_drift" in types
    assert "rhel_eol_release" in types
    assert "rhel_eol_or_unknown_cycle" in types
    assert rep["grade"] == "F"


def test_moto_aws_ami_rdssnap_snspol_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        rds = boto3.client("rds", region_name="us-east-1")
        sns = boto3.client("sns", region_name="us-east-1")

        inst = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
        ami_id = ec2.create_image(InstanceId=inst, Name="srv-ami-public")["ImageId"]
        ec2.modify_image_attribute(ImageId=ami_id, LaunchPermission={"Add": [{"Group": "all"}]})

        rds.create_db_instance(
            DBInstanceIdentifier="srv-db-open",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            StorageEncrypted=False,
        )
        rds.create_db_snapshot(DBInstanceIdentifier="srv-db-open", DBSnapshotIdentifier="srv-snap-open")
        rds.modify_db_snapshot_attribute(
            DBSnapshotIdentifier="srv-snap-open",
            AttributeName="restore",
            ValuesToAdd=["all"],
        )

        t_arn = sns.create_topic(Name="srv-sns-open")["TopicArn"]
        sns.set_topic_attributes(
            TopicArn=t_arn,
            AttributeName="Policy",
            AttributeValue=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "SNS:Publish", "Resource": t_arn}],
            }),
        )

        rep = audit_aws_ami_rdssnap_snspol_posture(
            ec2_client=ec2,
            rds_client=rds,
            sns_client=sns,
            region="us-east-1",
        )
        assert rep["schema"] == "mmit.server.aws_ami_rdssnap_snspol_posture.v1"
        assert rep["amis_checked"] == 1
        assert rep["snapshots_checked"] == 1
        assert rep["topics_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_ec2_ami_publicly_shared" in types
        assert "aws_rds_snapshot_unencrypted" in types
        assert "aws_rds_snapshot_publicly_shared" in types
        assert "aws_sns_topic_public_wildcard_policy" in types
        assert rep["score"] < 10


def test_moto_aws_ami_rdssnap_snspol_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        rds = boto3.client("rds", region_name="us-east-1")
        sns = boto3.client("sns", region_name="us-east-1")

        inst = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
        ec2.create_image(InstanceId=inst, Name="srv-ami-private")

        rds.create_db_instance(
            DBInstanceIdentifier="srv-db-hardened",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            StorageEncrypted=True,
        )
        rds.create_db_snapshot(DBInstanceIdentifier="srv-db-hardened", DBSnapshotIdentifier="srv-snap-hardened")

        t_arn = sns.create_topic(Name="srv-sns-hardened")["TopicArn"]
        sns.set_topic_attributes(
            TopicArn=t_arn,
            AttributeName="Policy",
            AttributeValue=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Principal": {"AWS": "123456789012"}, "Action": "SNS:Publish", "Resource": t_arn}],
            }),
        )

        rep = audit_aws_ami_rdssnap_snspol_posture(
            ec2_client=ec2,
            rds_client=rds,
            sns_client=sns,
            region="us-east-1",
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []

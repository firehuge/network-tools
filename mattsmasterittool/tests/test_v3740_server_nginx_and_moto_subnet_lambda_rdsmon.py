import io
import json
import zipfile

import pytest

from app.p4.patching import (
    audit_aws_subnet_lambda_env_rds_monitoring_posture,
    audit_nginx_server_fleet_lifecycle,
    fetch_nginx_release_lifecycle,
)


def _dummy_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(e, c): return 200")
    return buf.getvalue()


def test_live_nginx_release_lifecycle():
    res = fetch_nginx_release_lifecycle()
    assert res["schema"] == "mmit.server.nginx_release_lifecycle.v1"
    assert res["cycle_count"] >= 15


def test_nginx_server_fleet_lifecycle_scoring():
    by_cycle = {
        "1.31": {"cycle": "1.31", "eol": "", "eol_flag": False, "latest": "1.31.11"},
        "1.30": {"cycle": "1.30", "eol": "", "eol_flag": False, "latest": "1.30.9"},
        "1.28": {"cycle": "1.28", "eol": "2026-04-14", "eol_flag": False, "latest": "1.28.3"},
    }
    rep = audit_nginx_server_fleet_lifecycle(
        [
            {"host": "192.0.2.10", "installed_version": "1.30.9"},
            {"host": "192.0.2.11", "installed_version": "1.30.2"},
            {"host": "192.0.2.12", "installed_version": "1.28.3"},
            {"host": "192.0.2.13", "installed_version": "1.18.0"},
        ],
        by_cycle=by_cycle,
        as_of_date="2026-12-28",
    )
    assert rep["schema"] == "mmit.server.nginx_fleet_lifecycle.v1"
    assert rep["hosts_audited"] == 4
    types = {f["type"] for f in rep["findings"]}
    assert "nginx_patch_drift" in types
    assert "nginx_eol_branch" in types
    assert "nginx_eol_or_unknown_cycle" in types
    assert rep["grade"] == "F"


def test_moto_aws_subnet_lambda_rdsmon_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        lam = boto3.client("lambda", region_name="us-east-1")
        rds = boto3.client("rds", region_name="us-east-1")

        vpc = ec2.create_vpc(CidrBlock="10.81.0.0/16")["Vpc"]["VpcId"]
        sn = ec2.create_subnet(VpcId=vpc, CidrBlock="10.81.1.0/24")["Subnet"]["SubnetId"]
        ec2.modify_subnet_attribute(SubnetId=sn, MapPublicIpOnLaunch={"Value": True})

        role = iam.create_role(
            RoleName="srv-lam-role",
            AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": []}),
        )["Role"]["Arn"]
        lam.create_function(
            FunctionName="srv-fn-open",
            Runtime="python3.12",
            Role=role,
            Handler="index.handler",
            Code={"ZipFile": _dummy_zip()},
            Environment={"Variables": {"DB_PASSWORD": "plain"}},
        )
        rds.create_db_instance(
            DBInstanceIdentifier="srv-rds-open",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            AutoMinorVersionUpgrade=False,
            CopyTagsToSnapshot=False,
            MonitoringInterval=0,
        )

        rep = audit_aws_subnet_lambda_env_rds_monitoring_posture(
            ec2_client=ec2,
            lambda_client=lam,
            rds_client=rds,
            region="us-east-1",
            subnet_ids=[sn],
        )
        assert rep["schema"] == "mmit.server.aws_subnet_lambda_rdsmon_posture.v1"
        assert rep["subnets_checked"] == 1
        assert rep["functions_checked"] == 1
        assert rep["rds_instances_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_ec2_subnet_auto_assign_public_ip" in types
        assert "aws_lambda_sensitive_env_no_kms" in types
        assert "aws_rds_auto_minor_upgrade_disabled" in types
        assert "aws_rds_copy_tags_to_snapshot_disabled" in types
        assert "aws_rds_enhanced_monitoring_disabled" in types
        assert rep["score"] == 50


def test_moto_aws_subnet_lambda_rdsmon_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        lam = boto3.client("lambda", region_name="us-east-1")
        rds = boto3.client("rds", region_name="us-east-1")

        vpc = ec2.create_vpc(CidrBlock="10.82.0.0/16")["Vpc"]["VpcId"]
        sn = ec2.create_subnet(VpcId=vpc, CidrBlock="10.82.1.0/24")["Subnet"]["SubnetId"]

        role = iam.create_role(
            RoleName="srv-lam-role",
            AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": []}),
        )["Role"]["Arn"]
        lam.create_function(
            FunctionName="srv-fn-hardened",
            Runtime="python3.12",
            Role=role,
            Handler="index.handler",
            Code={"ZipFile": _dummy_zip()},
            Environment={"Variables": {"DB_PASSWORD": "enc"}},
            KMSKeyArn="arn:aws:kms:us-east-1:123456789012:key/12345678-1234-1234-1234-123456789012",
        )
        rds.create_db_instance(
            DBInstanceIdentifier="srv-rds-hardened",
            DBInstanceClass="db.t3.micro",
            Engine="postgres",
            AutoMinorVersionUpgrade=True,
            CopyTagsToSnapshot=True,
            MonitoringInterval=60,
            MonitoringRoleArn="arn:aws:iam::123456789012:role/rds-monitoring-role",
        )

        rep = audit_aws_subnet_lambda_env_rds_monitoring_posture(
            ec2_client=ec2,
            lambda_client=lam,
            rds_client=rds,
            region="us-east-1",
            subnet_ids=[sn],
        )
        assert rep["score"] == 100
        assert rep["grade"] == "A"
        assert rep["findings"] == []

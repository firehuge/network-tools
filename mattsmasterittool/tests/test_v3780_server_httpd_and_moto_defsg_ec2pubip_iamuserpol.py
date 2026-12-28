import json

import pytest

from app.p4.patching import (
    audit_apache_httpd_fleet_lifecycle,
    audit_aws_defsg_ec2pubip_iamuserpol_posture,
    fetch_apache_httpd_release_lifecycle,
)

_POLICY = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]})


def test_live_apache_httpd_release_lifecycle():
    res = fetch_apache_httpd_release_lifecycle()
    assert res["schema"] == "mmit.server.apache_httpd_release_lifecycle.v1"
    assert "2.4" in res["by_cycle"]


def test_apache_httpd_fleet_lifecycle_scoring():
    by_cycle = {
        "2.4": {"cycle": "2.4", "eol": "", "eol_flag": False, "latest": "2.4.72"},
        "2.2": {"cycle": "2.2", "eol": "2017-07-11", "eol_flag": False, "latest": "2.2.34"},
    }
    rep = audit_apache_httpd_fleet_lifecycle(
        [
            {"host": "192.0.2.40", "installed_version": "2.4.72"},
            {"host": "192.0.2.41", "installed_version": "2.4.58"},
            {"host": "192.0.2.42", "installed_version": "2.2.34"},
        ],
        by_cycle=by_cycle,
        as_of_date="2026-12-28",
    )
    types = {f["type"] for f in rep["findings"]}
    assert types == {"httpd_patch_drift", "httpd_eol_branch"}
    assert rep["score"] == 100 - 30 - 8


def test_moto_aws_defsg_ec2pubip_iamuserpol_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16")["Vpc"]["VpcId"]
        sn = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.1.0/24")["Subnet"]["SubnetId"]
        img = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1, SubnetId=sn)
        pol = iam.create_policy(PolicyName="svc-read", PolicyDocument=_POLICY)["Policy"]["Arn"]
        iam.create_user(UserName="svc-ops")
        iam.attach_user_policy(UserName="svc-ops", PolicyArn=pol)
        iam.put_user_policy(UserName="svc-ops", PolicyName="svc-inline", PolicyDocument=_POLICY)

        rep = audit_aws_defsg_ec2pubip_iamuserpol_posture(ec2_client=ec2, iam_client=iam, vpc_ids=[vpc])
        assert rep["schema"] == "mmit.server.aws_defsg_ec2pubip_iamuserpol_posture.v1"
        assert rep["default_sgs_checked"] == 1
        assert rep["instances_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert "aws_default_sg_not_restricted" in types
        assert "aws_iam_user_direct_policy" in types


def test_moto_aws_defsg_iamuserpol_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        vpc = ec2.create_vpc(CidrBlock="10.92.0.0/16")["Vpc"]["VpcId"]
        sg = ec2.describe_security_groups(
            Filters=[{"Name": "vpc-id", "Values": [vpc]}, {"Name": "group-name", "Values": ["default"]}]
        )["SecurityGroups"][0]
        if sg.get("IpPermissionsEgress"):
            ec2.revoke_security_group_egress(GroupId=sg["GroupId"], IpPermissions=sg["IpPermissionsEgress"])
        if sg.get("IpPermissions"):
            ec2.revoke_security_group_ingress(GroupId=sg["GroupId"], IpPermissions=sg["IpPermissions"])
        pol = iam.create_policy(PolicyName="svc-read", PolicyDocument=_POLICY)["Policy"]["Arn"]
        iam.create_group(GroupName="svc-readers")
        iam.attach_group_policy(GroupName="svc-readers", PolicyArn=pol)
        iam.create_user(UserName="svc-ops")
        iam.add_user_to_group(GroupName="svc-readers", UserName="svc-ops")

        rep = audit_aws_defsg_ec2pubip_iamuserpol_posture(ec2_client=ec2, iam_client=iam, vpc_ids=[vpc])
        assert rep["findings"] == []
        assert rep["grade"] == "A"

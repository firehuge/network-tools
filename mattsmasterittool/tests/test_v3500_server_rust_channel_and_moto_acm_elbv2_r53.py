"""v3500: Live zero-key Rust Toolchain Release Channel auditor + Moto AWS ACM/ELBv2/Route 53 gate."""

import pytest

from app.p4.patching import (
    audit_aws_acm_elbv2_and_route53_server_posture,
    audit_server_rust_toolchains_drift,
    fetch_rust_toolchain_channel,
)


def test_rust_channel_validation_rejects_unknown_channel():
    with pytest.raises(ValueError):
        fetch_rust_toolchain_channel("../evil")
    with pytest.raises(ValueError):
        fetch_rust_toolchain_channel("canary")


def test_rust_channel_live_zero_key_fetch_stable():
    meta = fetch_rust_toolchain_channel("stable")
    assert meta["schema"] == "mmit.server.rust_toolchain_channel.v1"
    assert meta["channel"] == "stable"
    assert meta["rustc_version"].startswith("1.")
    assert meta["cargo_version"]
    assert meta["release_date"]


def test_rust_toolchains_drift_scoring():
    upstream = {
        "stable": {"rustc_version": "1.101.0"},
    }
    res = audit_server_rust_toolchains_drift(
        [
            {"host": "192.0.2.130", "channel": "stable", "rustc_version": "1.101.0"},
            {"host": "192.0.2.131", "channel": "stable", "rustc_version": "1.90.0"},
            {"host": "192.0.2.132", "channel": "stable", "rustc_version": "1.100.0"},
            {"host": "192.0.2.133", "channel": "beta", "rustc_version": "1.102.0"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.rust_toolchains_drift.v1"
    assert res["hosts_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert types == {
        "major_rust_toolchain_drift",
        "minor_or_patch_rust_toolchain_drift",
        "rust_channel_metadata_missing",
    }


def test_moto_aws_acm_elbv2_and_route53_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        ec2 = boto3.client("ec2", region_name="us-east-1")
        acm = boto3.client("acm", region_name="us-east-1")
        elbv2 = boto3.client("elbv2", region_name="us-east-1")
        r53 = boto3.client("route53", region_name="us-east-1")

        # 1 pending ACM cert
        acm.request_certificate(DomainName="sim.example.net", ValidationMethod="DNS")

        # 1 ALB with cleartext HTTP listener (forward, no HTTPS redirect)
        vpc_id = ec2.create_vpc(CidrBlock="10.201.0.0/16")["Vpc"]["VpcId"]
        s1 = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.201.1.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
        s2 = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.201.2.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
        lb_arn = elbv2.create_load_balancer(Name="mmit-sim-alb", Subnets=[s1, s2])["LoadBalancers"][0]["LoadBalancerArn"]
        tg_arn = elbv2.create_target_group(Name="mmit-sim-tg", Protocol="HTTP", Port=80, VpcId=vpc_id)["TargetGroups"][0]["TargetGroupArn"]
        elbv2.create_listener(
            LoadBalancerArn=lb_arn,
            Protocol="HTTP",
            Port=80,
            DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
        )

        # 1 public Route 53 hosted zone with no query logging
        r53.create_hosted_zone(Name="sim.example.net", CallerReference="mmit-v3500-ref-1")

        report = audit_aws_acm_elbv2_and_route53_server_posture(
            acm_client=acm,
            elbv2_client=elbv2,
            route53_client=r53,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_acm_elbv2_r53_posture.v1"
        assert report["certs_checked"] == 1
        assert report["listeners_checked"] == 1
        assert report["zones_checked"] == 1
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_acm_certificate_not_issued",
            "aws_elbv2_http_listener_missing_https_redirect",
            "aws_route53_public_zone_missing_query_logging",
        }
        assert report["score"] == 56
        assert report["grade"] == "F"

import json

import pytest

from app.p4.sbom import (
    audit_aws_s3ownership_iamsession_ec2monitoring_posture,
    audit_memcached_server_fleet_lifecycle,
    fetch_memcached_release_lifecycle,
)

# Realistic fixture: every published Memcached branch is non-LTS.
_MEMCACHED_CYCLES = [
    {"cycle": "1.6", "eol": False, "latest": "1.6.47", "lts": False},
    {"cycle": "1.5", "eol": "2020-03-09", "latest": "1.5.22", "lts": False},
    {"cycle": "1.4", "eol": True, "latest": "1.4.39", "lts": False},
]


class _FakeResp:
    def __init__(self, payload, content=b"[]"):
        self._payload = payload
        self.content = content
        self.status_code = 200

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


def _mock_feed(monkeypatch, payload, content=None):
    import httpx

    calls = []

    def fake_get(url, timeout=None, follow_redirects=None):
        calls.append((url, timeout, follow_redirects))
        return _FakeResp(payload, content=json.dumps(payload).encode() if content is None else content)

    monkeypatch.setattr(httpx, "get", fake_get)
    return calls


def test_memcached_release_lifecycle_mocked_httpx(monkeypatch):
    calls = _mock_feed(monkeypatch, _MEMCACHED_CYCLES)
    res = fetch_memcached_release_lifecycle()
    assert res["schema"] == "mmit.server.memcached_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/memcached.json"
    assert calls == [("https://endoflife.date/api/memcached.json", 10.0, False)]
    assert res["cycle_count"] == 3
    assert res["by_cycle"]["1.6"]["lts"] is False
    assert res["by_cycle"]["1.6"]["eol"] == ""
    assert res["by_cycle"]["1.5"]["eol"] == "2020-03-09"
    assert res["by_cycle"]["1.4"]["eol_flag"] is True


def test_memcached_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    _mock_feed(monkeypatch, [], content=b"x" * 512_001)
    with pytest.raises(ValueError, match="memcached_lifecycle_response_too_large"):
        fetch_memcached_release_lifecycle()

    _mock_feed(monkeypatch, {"oops": 1})
    with pytest.raises(ValueError, match="memcached_lifecycle_unexpected_payload"):
        fetch_memcached_release_lifecycle()


def test_memcached_fleet_lifecycle_clean(monkeypatch):
    calls = _mock_feed(monkeypatch, _MEMCACHED_CYCLES)
    rep = audit_memcached_server_fleet_lifecycle(
        [{"host": "192.0.2.70", "installed_version": "1.6.47"}],
        as_of_date="2026-12-28",
    )
    assert len(calls) == 1
    assert rep["hosts_audited"] == 1
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


def test_memcached_fleet_lifecycle_findings(monkeypatch):
    _mock_feed(monkeypatch, _MEMCACHED_CYCLES)
    cycles = fetch_memcached_release_lifecycle()["by_cycle"]
    rep = audit_memcached_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "1.6.40"},
            {"host": "198.51.100.61", "installed_version": "1.5.22"},
        ],
        by_cycle=cycles,
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"]) for f in rep["findings"]] == [
        ("memcached_patch_drift", "high"),
        ("memcached_eol_branch", "critical"),
    ]
    assert rep["score"] == 100 - 18 - 30

    floored = audit_memcached_server_fleet_lifecycle(
        [
            {"host": "192.0.2.62", "installed_version": "1.5.22"},
            {"host": "198.51.100.63", "installed_version": "1.4.39"},
            {"host": "203.0.113.64", "installed_version": "1.3.0"},
            {"host": "203.0.113.65", "installed_version": "invalid"},
        ],
        by_cycle=cycles,
        as_of_date="2026-12-28",
    )
    assert [f["type"] for f in floored["findings"]] == [
        "memcached_eol_branch",
        "memcached_eol_branch",
        "memcached_eol_or_unknown_cycle",
        "memcached_eol_or_unknown_cycle",
    ]
    assert all(f["severity"] == "critical" for f in floored["findings"])
    assert floored["score"] == 0
    assert floored["grade"] == "F"


def test_memcached_non_lts_flagged_when_feed_has_lts_branch(monkeypatch):
    feed = [
        {"cycle": "1.7", "eol": False, "latest": "1.7.2", "lts": False},
        {"cycle": "1.6", "eol": False, "latest": "1.6.47", "lts": "2025-01-01"},
    ]
    _mock_feed(monkeypatch, feed)
    rep = audit_memcached_server_fleet_lifecycle(
        [
            {"host": "192.0.2.73", "installed_version": "1.6.47"},
            {"host": "198.51.100.74", "installed_version": "1.7.2"},
        ],
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"], f["cycle"]) for f in rep["findings"]] == [
        ("memcached_non_lts_branch", "low", "1.7"),
    ]
    assert rep["score"] == 100 - 3


@pytest.fixture
def aws(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with moto.mock_aws():
        yield {name: boto3.client(name, region_name="us-east-1") for name in ("s3", "iam", "ec2")}


def _setup(aws, *, ownership="BucketOwnerEnforced", session=3600, monitoring=True):
    aws["s3"].create_bucket(Bucket="svc-ops-bucket")
    if ownership is not None:
        aws["s3"].put_bucket_ownership_controls(
            Bucket="svc-ops-bucket",
            OwnershipControls={"Rules": [{"ObjectOwnership": ownership}]},
        )
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    aws["iam"].create_role(
        RoleName="svc-ops",
        AssumeRolePolicyDocument=json.dumps(trust),
        MaxSessionDuration=session,
    )
    ec2 = aws["ec2"]
    img = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    return ec2.run_instances(
        ImageId=img, MinCount=1, MaxCount=1, InstanceType="t3.micro",
        Monitoring={"Enabled": monitoring},
    )["Instances"][0]["InstanceId"]


def _audit(aws):
    return audit_aws_s3ownership_iamsession_ec2monitoring_posture(
        s3_client=aws["s3"], iam_client=aws["iam"], ec2_client=aws["ec2"],
    )


def test_moto_aws_s3ownership_iamsession_ec2monitoring_clean(aws):
    _setup(aws)
    rep = _audit(aws)
    assert rep["schema"] == "mmit.server.aws_s3ownership_iamsession_ec2monitoring_posture.v1"
    assert (rep["buckets_checked"], rep["roles_checked"], rep["instances_checked"]) == (1, 1, 1)
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


@pytest.mark.parametrize("ownership", ["ObjectWriter", "BucketOwnerPreferred", None])
def test_moto_aws_s3ownership_finding_only(aws, ownership):
    _setup(aws, ownership=ownership)
    rep = _audit(aws)
    assert [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]] == [
        ("aws_s3_bucket_acls_not_disabled", "medium", "svc-ops-bucket"),
    ]
    assert rep["score"] == 100 - 8


def test_moto_aws_iamsession_finding_only(aws):
    _setup(aws, session=43200)
    rep = _audit(aws)
    assert [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]] == [
        ("aws_iam_role_session_duration_extended", "medium", "svc-ops"),
    ]
    assert rep["findings"][0]["max_session_duration"] == 43200
    assert rep["score"] == 100 - 8


def test_moto_aws_ec2monitoring_finding_only(aws):
    iid = _setup(aws, monitoring=False)
    rep = _audit(aws)
    assert [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]] == [
        ("aws_ec2_detailed_monitoring_disabled", "low", iid),
    ]
    assert rep["score"] == 100 - 3

    aws["ec2"].terminate_instances(InstanceIds=[iid])
    terminated = _audit(aws)
    assert terminated["instances_checked"] == 0
    assert terminated["findings"] == []


def test_moto_aws_s3ownership_iamsession_ec2monitoring_all_findings(aws):
    _setup(aws, ownership="ObjectWriter", session=7200, monitoring=False)
    rep = _audit(aws)
    assert {f["type"] for f in rep["findings"]} == {
        "aws_s3_bucket_acls_not_disabled",
        "aws_iam_role_session_duration_extended",
        "aws_ec2_detailed_monitoring_disabled",
    }
    assert rep["score"] == 100 - 8 - 8 - 3

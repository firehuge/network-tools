import io
import json
import zipfile

import pytest

from app.p4.patching import (
    audit_aws_s3replication_iamboundary_lambdaconcurrency_posture,
    audit_couchdb_server_fleet_lifecycle,
    fetch_couchdb_release_lifecycle,
)

_COUCHDB_CYCLES = [
    {"cycle": "9.1", "eol": "2028-04-30", "latest": "9.1.2", "lts": True},
    {"cycle": "9.0", "eol": "2027-04-30", "latest": "9.0.4", "lts": False},
    {"cycle": "8.0", "eol": "2026-09-15", "latest": "8.0.2", "lts": False},
    {"cycle": "7.0", "eol": True, "latest": "7.0.3", "lts": False},
]


class _FakeResp:
    def __init__(self, payload, content=None):
        self._payload = payload
        self.content = json.dumps(payload).encode() if content is None else content
        self.status_code = 200

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


def _mock_feed(monkeypatch, payload=None):
    import httpx

    calls = []

    def fake_get(url, timeout=None, follow_redirects=None):
        calls.append((url, timeout, follow_redirects))
        return _FakeResp(_COUCHDB_CYCLES if payload is None else payload)

    monkeypatch.setattr(httpx, "get", fake_get)
    return calls


def test_couchdb_release_lifecycle_mocked_httpx(monkeypatch):
    calls = _mock_feed(monkeypatch)
    res = fetch_couchdb_release_lifecycle()
    assert res["schema"] == "mmit.server.couchdb_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/couchdb.json"
    assert calls == [("https://endoflife.date/api/couchdb.json", 10.0, False)]
    assert res["cycle_count"] == 4
    assert res["by_cycle"]["9.1"]["lts"] is True
    assert res["by_cycle"]["7.0"]["eol"] == ""
    assert res["by_cycle"]["7.0"]["eol_flag"] is True


def test_couchdb_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    import httpx

    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: _FakeResp([], content=b"x" * 512_001))
    with pytest.raises(ValueError, match="couchdb_lifecycle_response_too_large"):
        fetch_couchdb_release_lifecycle()

    _mock_feed(monkeypatch, {"oops": 1})
    with pytest.raises(ValueError, match="couchdb_lifecycle_unexpected_payload"):
        fetch_couchdb_release_lifecycle()


def test_couchdb_fleet_lifecycle_clean(monkeypatch):
    calls = _mock_feed(monkeypatch)
    rep = audit_couchdb_server_fleet_lifecycle(
        [{"host": "192.0.2.70", "installed_version": "9.1.2"}],
        as_of_date="2026-12-28",
    )
    assert len(calls) == 1
    assert rep["hosts_audited"] == 1
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


def test_couchdb_fleet_lifecycle_findings(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_couchdb_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "9.1.2"},
            {"host": "198.51.100.61", "installed_version": "9.1.0"},
            {"host": "203.0.113.62", "installed_version": "9.0.4"},
            {"host": "192.0.2.63", "installed_version": "8.0.2"},
        ],
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"]) for f in rep["findings"]] == [
        ("couchdb_patch_drift", "high"),
        ("couchdb_non_lts_branch", "low"),
        ("couchdb_eol_branch", "critical"),
    ]
    assert rep["score"] == 100 - 18 - 3 - 30


def test_couchdb_fleet_lifecycle_floor_and_unknown(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_couchdb_server_fleet_lifecycle(
        [
            {"host": "192.0.2.64", "installed_version": "7.0.3"},
            {"host": "192.0.2.65", "installed_version": "6.0.1"},
            {"host": "198.51.100.66", "installed_version": "8.0.2"},
            {"host": "203.0.113.67", "installed_version": "unknown"},
        ],
        as_of_date="2026-12-28",
    )
    assert [f["type"] for f in rep["findings"]] == [
        "couchdb_eol_branch",
        "couchdb_eol_or_unknown_cycle",
        "couchdb_eol_branch",
        "couchdb_eol_or_unknown_cycle",
    ]
    assert rep["score"] == 0
    assert rep["grade"] == "F"


def test_couchdb_non_lts_skipped_when_feed_has_no_lts_branch(monkeypatch):
    _mock_feed(monkeypatch, [dict(item, lts=False) for item in _COUCHDB_CYCLES])
    rep = audit_couchdb_server_fleet_lifecycle(
        [{"host": "198.51.100.74", "installed_version": "9.0.4"}],
        as_of_date="2026-12-28",
    )
    assert rep["findings"] == []
    assert rep["score"] == 100


def test_couchdb_legacy_major_cycle(monkeypatch):
    _mock_feed(monkeypatch, [{"cycle": "1", "eol": "2018-07-10", "latest": "1.7.2", "lts": False}])
    rep = audit_couchdb_server_fleet_lifecycle(
        [{"host": "192.0.2.75", "installed_version": "1.7.2"}],
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"], f["cycle"]) for f in rep["findings"]] == [
        ("couchdb_eol_branch", "critical", "1"),
    ]
    assert rep["score"] == 70


@pytest.fixture
def aws(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with moto.mock_aws():
        yield {name: boto3.client(name, region_name="us-east-1") for name in ("s3", "iam", "lambda")}


def _replication(aws, source, destination, status="Enabled"):
    role = aws["iam"].get_role(RoleName="svc-ops")["Role"]["Arn"]
    aws["s3"].put_bucket_replication(
        Bucket=source,
        ReplicationConfiguration={
            "Role": role,
            "Rules": [{
                "ID": "replicate-all",
                "Status": status,
                "Priority": 1,
                "Filter": {"Prefix": ""},
                "DeleteMarkerReplication": {"Status": "Disabled"},
                "Destination": {"Bucket": f"arn:aws:s3:::{destination}"},
            }],
        },
    )


def _setup(aws, *, replication="Enabled", boundary=True, concurrency=5):
    s3, iam, lam = aws["s3"], aws["iam"], aws["lambda"]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(RoleName="svc-ops", AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    if boundary:
        policy = iam.create_policy(
            PolicyName="svc-ops-boundary",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
            }),
        )["Policy"]["Arn"]
        iam.put_role_permissions_boundary(RoleName="svc-ops", PermissionsBoundary=policy)

    buckets = ("svc-ops-primary", "svc-ops-replica")
    for bucket in buckets:
        s3.create_bucket(Bucket=bucket)
        s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    if replication is not None:
        _replication(aws, buckets[0], buckets[1], replication)
    _replication(aws, buckets[1], buckets[0])

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("index.py", "def handler(event, context):\n    return 1\n")
    lam.create_function(
        FunctionName="svc-ops-fn",
        Runtime="python3.12",
        Role=role,
        Handler="index.handler",
        Code={"ZipFile": buf.getvalue()},
    )
    if concurrency is not None:
        lam.put_function_concurrency(FunctionName="svc-ops-fn", ReservedConcurrentExecutions=concurrency)


def _audit(aws):
    return audit_aws_s3replication_iamboundary_lambdaconcurrency_posture(
        s3_client=aws["s3"], iam_client=aws["iam"], lambda_client=aws["lambda"],
    )


def _found(rep):
    return [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]]


@pytest.mark.parametrize("concurrency", [5, 0])
def test_moto_aws_s3replication_iamboundary_lambdaconcurrency_clean(aws, concurrency):
    _setup(aws, concurrency=concurrency)
    rep = _audit(aws)
    assert rep["schema"] == "mmit.server.aws_s3replication_iamboundary_lambdaconcurrency_posture.v1"
    assert (rep["buckets_checked"], rep["roles_checked"], rep["functions_checked"]) == (2, 1, 1)
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


@pytest.mark.parametrize("replication", [None, "Disabled"])
def test_moto_aws_s3replication_finding_only(aws, replication):
    _setup(aws, replication=replication)
    rep = _audit(aws)
    assert _found(rep) == [("aws_s3_bucket_replication_disabled", "medium", "svc-ops-primary")]
    assert rep["score"] == 100 - 8


def test_moto_aws_iamboundary_finding_only(aws):
    _setup(aws, boundary=False)
    rep = _audit(aws)
    assert _found(rep) == [("aws_iam_role_permissions_boundary_missing", "medium", "svc-ops")]
    assert rep["score"] == 100 - 8


def test_moto_aws_lambdaconcurrency_finding_only(aws):
    _setup(aws, concurrency=None)
    rep = _audit(aws)
    assert _found(rep) == [("aws_lambda_reserved_concurrency_missing", "low", "svc-ops-fn")]
    assert rep["score"] == 100 - 3


def test_moto_aws_s3replication_iamboundary_lambdaconcurrency_all_findings(aws):
    _setup(aws, replication=None, boundary=False, concurrency=None)
    rep = _audit(aws)
    assert {f["type"] for f in rep["findings"]} == {
        "aws_s3_bucket_replication_disabled",
        "aws_iam_role_permissions_boundary_missing",
        "aws_lambda_reserved_concurrency_missing",
    }
    assert rep["score"] == 100 - 8 - 8 - 3


def test_moto_aws_s3_access_errors_are_not_silenced(aws):
    from botocore.exceptions import ClientError

    class DeniedS3:
        def list_buckets(self, **kw):
            return {"Buckets": [{"Name": "svc-ops-primary"}]}

        def get_bucket_replication(self, **kw):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "GetBucketReplication")

    with pytest.raises(ClientError):
        audit_aws_s3replication_iamboundary_lambdaconcurrency_posture(
            s3_client=DeniedS3(), iam_client=aws["iam"], lambda_client=aws["lambda"],
        )

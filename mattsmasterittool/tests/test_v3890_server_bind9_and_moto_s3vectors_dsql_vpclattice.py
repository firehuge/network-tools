import json

import pytest

from app.p4.sbom import (
    audit_aws_s3vectors_dsql_vpclattice_posture,
    audit_bind9_server_fleet_lifecycle,
    fetch_bind9_release_lifecycle,
)

_BIND9_CYCLES = [
    {"cycle": "9.1", "eol": False, "latest": "9.1.12", "lts": True},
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
        return _FakeResp(_BIND9_CYCLES if payload is None else payload)

    monkeypatch.setattr(httpx, "get", fake_get)
    return calls


def test_bind9_release_lifecycle_mocked_httpx(monkeypatch):
    calls = _mock_feed(monkeypatch)
    res = fetch_bind9_release_lifecycle()
    assert res["schema"] == "mmit.server.bind9_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/bind-9.json"
    assert calls == [("https://endoflife.date/api/bind-9.json", 10.0, False)]
    assert res["cycle_count"] == 4
    assert res["by_cycle"]["9.1"]["lts"] is True
    assert res["by_cycle"]["7.0"]["eol"] == ""
    assert res["by_cycle"]["7.0"]["eol_flag"] is True


def test_bind9_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    import httpx

    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: _FakeResp([], content=b"x" * 512_001))
    with pytest.raises(ValueError, match="bind9_lifecycle_response_too_large"):
        fetch_bind9_release_lifecycle()

    _mock_feed(monkeypatch, {"oops": 1})
    with pytest.raises(ValueError, match="bind9_lifecycle_unexpected_payload"):
        fetch_bind9_release_lifecycle()


@pytest.mark.parametrize("status", [302, 503])
def test_bind9_release_lifecycle_http_errors(monkeypatch, status):
    import httpx

    response = httpx.Response(status, request=httpx.Request("GET", "https://endoflife.date/api/bind-9.json"))
    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: response)
    with pytest.raises(httpx.HTTPStatusError):
        fetch_bind9_release_lifecycle()


def test_bind9_fleet_lifecycle_clean(monkeypatch):
    calls = _mock_feed(monkeypatch)
    rep = audit_bind9_server_fleet_lifecycle(
        [
            {"host": "192.0.2.70", "installed_version": "9.1.12"},
            {"host": "198.51.100.71", "installed_version": "v9.1.12"},
        ],
        as_of_date="2026-12-28",
    )
    assert len(calls) == 1
    assert rep["hosts_audited"] == 2
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


def test_bind9_fleet_lifecycle_findings(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_bind9_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "9.1.12"},
            {"host": "198.51.100.61", "installed_version": "9.1.2"},
            {"host": "203.0.113.62", "installed_version": "9.0.4"},
            {"host": "192.0.2.63", "installed_version": "8.0.2"},
        ],
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"]) for f in rep["findings"]] == [
        ("bind9_patch_drift", "high"),
        ("bind9_non_lts_branch", "low"),
        ("bind9_eol_branch", "critical"),
    ]
    assert rep["score"] == 100 - 18 - 3 - 30


def test_bind9_fleet_lifecycle_floor_and_unknown(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_bind9_server_fleet_lifecycle(
        [
            {"host": "192.0.2.64", "installed_version": "7.0.3"},
            {"host": "192.0.2.65", "installed_version": "6.0.1"},
            {"host": "198.51.100.66", "installed_version": "8.0.2"},
            {"host": "203.0.113.67", "installed_version": "unknown"},
        ],
        as_of_date="2026-12-28",
    )
    assert [f["type"] for f in rep["findings"]] == [
        "bind9_eol_branch",
        "bind9_eol_or_unknown_cycle",
        "bind9_eol_branch",
        "bind9_eol_or_unknown_cycle",
    ]
    assert rep["score"] == 0
    assert rep["grade"] == "F"


@pytest.mark.parametrize("omit_lts", [False, True])
def test_bind9_non_lts_skipped_when_feed_has_no_lts_branch(monkeypatch, omit_lts):
    feed = [dict(item, lts=False) for item in _BIND9_CYCLES]
    if omit_lts:
        for item in feed:
            item.pop("lts")
    _mock_feed(monkeypatch, feed)
    rep = audit_bind9_server_fleet_lifecycle(
        [{"host": "198.51.100.74", "installed_version": "9.0.4"}],
        as_of_date="2026-12-28",
    )
    assert rep["findings"] == []
    assert rep["score"] == 100



@pytest.mark.parametrize("version,expected", [
    ("9.1.12-P1", []),
    ("9.1.12-S1", []),
    ("9.1.13rc1", []),
    ("9.1.12rc1", [("bind9_patch_drift", "high")]),
    ("8.9.1", [("bind9_eol_or_unknown_cycle", "critical")]),
])
def test_bind9_version_suffixes(monkeypatch, version, expected):
    _mock_feed(monkeypatch)
    rep = audit_bind9_server_fleet_lifecycle([{"host": "192.0.2.80", "installed_version": version}])
    assert [(f["type"], f["severity"]) for f in rep["findings"]] == expected



_ACCOUNT = "123456789012"
_OWNER = {"AWS": f"arn:aws:iam::{_ACCOUNT}:root"}


@pytest.fixture
def aws(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with moto.mock_aws():
        yield {name: boto3.client(name, region_name="us-east-1") for name in ("s3vectors", "dsql", "vpc-lattice")}


def _setup(aws, *, lattice_auth="AWS_IAM"):
    aws["s3vectors"].create_vector_bucket(vectorBucketName="svc-ops")
    cluster = aws["dsql"].create_cluster(deletionProtectionEnabled=True)
    lattice_kwargs = {"name": "svc-ops"}
    if lattice_auth is not None:
        lattice_kwargs["authType"] = lattice_auth
    service = aws["vpc-lattice"].create_service(**lattice_kwargs)
    return {
        "vector": aws["s3vectors"].get_vector_bucket(vectorBucketName="svc-ops")["vectorBucket"]["vectorBucketArn"],
        "cluster": cluster["identifier"],
        "cluster_arn": cluster["arn"],
        "service": service["arn"],
    }


def _policy(principal, *, condition=None, effect="Allow"):
    statement = {
        "Effect": effect,
        "Principal": principal,
        "Action": "*",
        "Resource": "*",
    }
    if condition is not None:
        statement["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _set_policy(aws, resources, kind, principal, **kwargs):
    policy = _policy(principal, **kwargs)
    if kind == "vector":
        aws["s3vectors"].put_vector_bucket_policy(vectorBucketName="svc-ops", policy=policy)
    else:
        aws["dsql"].put_cluster_policy(identifier=resources["cluster"], policy=policy)


def _audit(aws):
    return audit_aws_s3vectors_dsql_vpclattice_posture(
        s3vectors_client=aws["s3vectors"], dsql_client=aws["dsql"],
        vpclattice_client=aws["vpc-lattice"],
    )


def _found(rep):
    return [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]]


def test_moto_aws_s3vectors_dsql_vpclattice_empty(aws):
    rep = _audit(aws)
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert (rep["vector_buckets_checked"], rep["dsql_clusters_checked"], rep["lattice_services_checked"]) == (0, 0, 0)


@pytest.mark.parametrize("mode", ["missing", "owner", "organization", "private_network", "deny"])
def test_moto_aws_s3vectors_dsql_vpclattice_clean(aws, mode):
    resources = _setup(aws)
    if mode != "missing":
        for kind in ("vector", "dsql"):
            if mode == "owner":
                _set_policy(aws, resources, kind, _OWNER)
            elif mode == "organization":
                _set_policy(aws, resources, kind, "*", condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}})
            elif mode == "private_network":
                _set_policy(aws, resources, kind, "*", condition={"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}})
            elif mode == "deny":
                _set_policy(aws, resources, kind, "*", effect="Deny")
    rep = _audit(aws)
    assert rep["schema"] == "mmit.server.aws_s3vectors_dsql_vpclattice_posture.v1"
    assert rep["environment_tier"] == "sandbox"
    assert (rep["vector_buckets_checked"], rep["dsql_clusters_checked"], rep["lattice_services_checked"]) == (1, 1, 1)
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


@pytest.mark.parametrize("principal,condition", [
    ("*", None),
    ({"AWS": ["*"]}, None),
    ("*", {"StringLike": {"aws:PrincipalArn": "*"}}),
    ("*", {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}),
])
def test_moto_aws_s3vectors_finding_only(aws, principal, condition):
    resources = _setup(aws)
    _set_policy(aws, resources, "vector", principal, condition=condition)
    rep = _audit(aws)
    assert _found(rep) == [("aws_s3_vectors_bucket_public_policy", "high", resources["vector"])]
    assert rep["score"] == 100 - 18


@pytest.mark.parametrize("principal", ["*", {"AWS": ["*"]}])
def test_moto_aws_dsql_finding_only(aws, principal):
    resources = _setup(aws)
    _set_policy(aws, resources, "dsql", principal)
    rep = _audit(aws)
    assert _found(rep) == [("aws_dsql_cluster_public_policy", "high", resources["cluster_arn"])]
    assert rep["score"] == 100 - 18


@pytest.mark.parametrize("auth", ["NONE", None])
def test_moto_aws_vpclattice_finding_only(aws, auth):
    resources = _setup(aws, lattice_auth=auth)
    rep = _audit(aws)
    assert _found(rep) == [("aws_vpc_lattice_service_iam_auth_disabled", "medium", resources["service"])]
    assert rep["findings"][0]["auth_type"] == "NONE"
    assert rep["score"] == 100 - 8


def test_moto_aws_s3vectors_dsql_vpclattice_all_findings(aws):
    resources = _setup(aws, lattice_auth="NONE")
    _set_policy(aws, resources, "vector", "*")
    _set_policy(aws, resources, "dsql", {"AWS": "*"})
    rep = _audit(aws)
    assert {f["type"] for f in rep["findings"]} == {
        "aws_s3_vectors_bucket_public_policy",
        "aws_dsql_cluster_public_policy",
        "aws_vpc_lattice_service_iam_auth_disabled",
    }
    assert rep["score"] == 100 - 18 - 18 - 8

    many = []
    for index in range(12):
        many.append(aws["vpc-lattice"].create_service(name=f"svc-ops-{index}", authType="NONE"))
    rep = _audit(aws)
    assert rep["score"] == 0
    assert rep["grade"] == "F"


@pytest.mark.parametrize("client,method,items_key,token_key", [
    ("s3vectors", "list_vector_buckets", "vectorBuckets", "nextToken"),
    ("dsql", "list_clusters", "clusters", "nextToken"),
    ("vpc-lattice", "list_services", "items", "nextToken"),
])
def test_moto_aws_s3vectors_dsql_vpclattice_pagination(aws, monkeypatch, client, method, items_key, token_key):
    resources = _setup(aws, lattice_auth="NONE")
    _set_policy(aws, resources, "vector", "*")
    _set_policy(aws, resources, "dsql", "*")
    original = getattr(aws[client], method)

    def paged(**kwargs):
        if kwargs.get(token_key) == "page-2":
            return original()
        return {items_key: [], token_key: "page-2"}

    monkeypatch.setattr(aws[client], method, paged)
    assert len(_audit(aws)["findings"]) == 3

    monkeypatch.setattr(aws[client], method, lambda **kwargs: {items_key: [], token_key: "repeated"})
    with pytest.raises(RuntimeError, match="aws_pagination_repeated_token"):
        _audit(aws)


@pytest.mark.parametrize("client,method", [
    ("s3vectors", "list_vector_buckets"),
    ("s3vectors", "get_vector_bucket_policy"),
    ("dsql", "list_clusters"),
    ("dsql", "get_cluster_policy"),
    ("vpc-lattice", "list_services"),
    ("vpc-lattice", "get_service"),
])
def test_moto_aws_access_denied_is_not_reported_clean(aws, monkeypatch, client, method):
    _setup(aws)
    from botocore.exceptions import ClientError

    def denied(**kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, method)

    monkeypatch.setattr(aws[client], method, denied)
    with pytest.raises(ClientError):
        _audit(aws)


@pytest.mark.parametrize("kind", ["vector", "dsql"])
def test_moto_aws_malformed_policy_is_not_reported_clean(aws, monkeypatch, kind):
    _setup(aws)
    if kind == "vector":
        monkeypatch.setattr(aws["s3vectors"], "get_vector_bucket_policy", lambda **kwargs: {"policy": "[]"})
    else:
        monkeypatch.setattr(aws["dsql"], "get_cluster_policy", lambda **kwargs: {"policy": "[]"})
    with pytest.raises(ValueError, match="aws_resource_policy_unexpected_payload"):
        _audit(aws)

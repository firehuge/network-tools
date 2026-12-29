import json
import secrets

import pytest

from app.p4.sbom import (
    audit_aws_lambdalayers_rdsproxies_redshiftlogs_posture,
    audit_squid_server_fleet_lifecycle,
    fetch_squid_release_lifecycle,
)

# Current Squid cycles are major versions; older cycles are major.minor. No branch is LTS.
_SQUID_CYCLES = [
    {"cycle": "7", "eol": False, "latest": "7.8", "lts": False},
    {"cycle": "6", "eol": "2025-07-10", "latest": "6.14", "lts": False},
    {"cycle": "4", "eol": True, "latest": "4.17", "lts": False},
    {"cycle": "3.5", "eol": "2018-08-07", "latest": "3.5.28", "lts": False},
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


def test_squid_release_lifecycle_mocked_httpx(monkeypatch):
    calls = _mock_feed(monkeypatch, _SQUID_CYCLES)
    res = fetch_squid_release_lifecycle()
    assert res["schema"] == "mmit.server.squid_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/squid.json"
    assert calls == [("https://endoflife.date/api/squid.json", 10.0, False)]
    assert res["cycle_count"] == 4
    assert res["by_cycle"]["7"]["lts"] is False
    assert res["by_cycle"]["7"]["eol"] == ""
    assert res["by_cycle"]["6"]["eol"] == "2025-07-10"
    assert res["by_cycle"]["4"]["eol_flag"] is True


def test_squid_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    _mock_feed(monkeypatch, [], content=b"x" * 512_001)
    with pytest.raises(ValueError, match="squid_lifecycle_response_too_large"):
        fetch_squid_release_lifecycle()

    _mock_feed(monkeypatch, [], content=b" " * 512_000)
    assert fetch_squid_release_lifecycle()["cycle_count"] == 0

    _mock_feed(monkeypatch, {"oops": 1})
    with pytest.raises(ValueError, match="squid_lifecycle_unexpected_payload"):
        fetch_squid_release_lifecycle()


@pytest.mark.parametrize("status", [302, 503])
def test_squid_release_lifecycle_rejects_http_errors(monkeypatch, status):
    import httpx

    def fake_get(url, timeout=None, follow_redirects=None):
        return httpx.Response(status, request=httpx.Request("GET", url))

    monkeypatch.setattr(httpx, "get", fake_get)
    with pytest.raises(httpx.HTTPStatusError):
        fetch_squid_release_lifecycle()


def test_squid_fleet_lifecycle_clean(monkeypatch):
    calls = _mock_feed(monkeypatch, _SQUID_CYCLES)
    rep = audit_squid_server_fleet_lifecycle(
        [
            {"host": "192.0.2.70", "installed_version": "7.8"},
            {"host": "192.0.2.71", "installed_version": "v7.8.0"},
        ],
        as_of_date="2026-12-28",
    )
    assert len(calls) == 1
    assert rep["hosts_audited"] == 2
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


def test_squid_fleet_lifecycle_findings(monkeypatch):
    _mock_feed(monkeypatch, _SQUID_CYCLES)
    cycles = fetch_squid_release_lifecycle()["by_cycle"]
    rep = audit_squid_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "7.7"},
            {"host": "198.51.100.61", "installed_version": "6.14"},
        ],
        by_cycle=cycles,
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"]) for f in rep["findings"]] == [
        ("squid_patch_drift", "high"),
        ("squid_eol_branch", "critical"),
    ]
    assert rep["findings"][0]["latest_version"] == "7.8"
    assert rep["score"] == 100 - 18 - 30

    eol = audit_squid_server_fleet_lifecycle(
        [
            {"host": "192.0.2.62", "installed_version": "3.5.28"},
            {"host": "198.51.100.63", "installed_version": "4.17"},
        ],
        by_cycle=cycles,
    )
    assert [(f["type"], f["cycle"]) for f in eol["findings"]] == [
        ("squid_eol_branch", "3.5"),
        ("squid_eol_branch", "4"),
    ]

    floored = audit_squid_server_fleet_lifecycle(
        [
            {"host": "192.0.2.62", "installed_version": "6.14"},
            {"host": "198.51.100.63", "installed_version": "4.17"},
            {"host": "203.0.113.64", "installed_version": "1.0"},
            {"host": "203.0.113.65", "installed_version": "invalid"},
        ],
        by_cycle=cycles,
        as_of_date="2026-12-28",
    )
    assert [f["type"] for f in floored["findings"]] == [
        "squid_eol_branch",
        "squid_eol_branch",
        "squid_eol_or_unknown_cycle",
        "squid_eol_or_unknown_cycle",
    ]
    assert all(f["severity"] == "critical" for f in floored["findings"])
    assert floored["score"] == 0
    assert floored["grade"] == "F"


def test_squid_non_lts_flagged_when_feed_has_lts_branch(monkeypatch):
    feed = [
        {"cycle": "8", "eol": False, "latest": "8.0", "lts": False},
        {"cycle": "7", "eol": False, "latest": "7.8", "lts": "2025-01-01"},
    ]
    _mock_feed(monkeypatch, feed)
    rep = audit_squid_server_fleet_lifecycle(
        [
            {"host": "192.0.2.73", "installed_version": "7.8"},
            {"host": "198.51.100.74", "installed_version": "8.0"},
        ],
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"], f["cycle"]) for f in rep["findings"]] == [
        ("squid_non_lts_branch", "low", "8"),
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
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    with moto.mock_aws():
        yield {name: boto3.client(name, region_name="us-east-1")
               for name in ("lambda", "rds", "redshift", "ec2", "s3")}


def _layer(aws, *, principal=None, organization=None, name="svc-ops"):
    lam = aws["lambda"]
    version = lam.publish_layer_version(LayerName=name, Content={"ZipFile": b"example"})
    if principal is not None:
        kwargs = {"OrganizationId": organization} if organization else {}
        lam.add_layer_version_permission(
            LayerName=name, VersionNumber=version["Version"], StatementId="svc-ops",
            Action="lambda:GetLayerVersion", Principal=principal, **kwargs,
        )
    return version["LayerVersionArn"]


def _proxy(aws, *, require_tls=True, name="svc-ops"):
    subnets = [s["SubnetId"] for s in aws["ec2"].describe_subnets()["Subnets"]]
    aws["rds"].create_db_proxy(
        DBProxyName=name, EngineFamily="POSTGRESQL", Auth=[],
        RoleArn="arn:aws:iam::123456789012:role/svc-ops",
        VpcSubnetIds=subnets, RequireTLS=require_tls,
    )


def _redshift(aws, *, logging=True, name="svc-ops"):
    rs = aws["redshift"]
    rs.create_cluster(
        ClusterIdentifier=name, NodeType="ra3.large", MasterUsername="svcops",
        MasterUserPassword="Aa1" + secrets.token_hex(12), Encrypted=True,
    )
    if logging:
        aws["s3"].create_bucket(Bucket="svc-ops-logs")
        rs.enable_logging(ClusterIdentifier=name, BucketName="svc-ops-logs", LogDestinationType="s3")


def _audit(aws):
    return audit_aws_lambdalayers_rdsproxies_redshiftlogs_posture(
        lambda_client=aws["lambda"], rds_client=aws["rds"], redshift_client=aws["redshift"],
    )


def _found(rep):
    return [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]]


def test_moto_aws_empty_account_clean(aws):
    rep = _audit(aws)
    assert rep["schema"] == "mmit.server.aws_lambdalayers_rdsproxies_redshiftlogs_posture.v1"
    assert rep["findings"] == []
    assert rep["score"] == 100


@pytest.mark.parametrize("principal,organization", [
    (None, None),
    ("123456789012", None),
    ("*", "o-example0001"),
])
def test_moto_aws_restricted_or_private_lambda_layer_clean(aws, principal, organization):
    _layer(aws, principal=principal, organization=organization)
    rep = _audit(aws)
    assert rep["layer_versions_checked"] == 1
    assert rep["findings"] == []
    assert rep["score"] == 100


def test_moto_aws_public_older_lambda_layer_finding(aws):
    public_arn = _layer(aws, principal="*")
    _layer(aws)
    rep = _audit(aws)
    assert rep["layer_versions_checked"] == 2
    assert _found(rep) == [("aws_lambda_layer_version_public", "high", public_arn)]
    assert rep["score"] == 100 - 18


@pytest.mark.parametrize("condition,public", [
    ({"StringEquals": {"aws:PrincipalOrgID": "o-example0001"}}, False),
    ({"IpAddress": {"aws:SourceIp": ["192.0.2.0/24"]}}, False),
    ({"IpAddress": {"aws:SourceIp": ["0.0.0.0/0"]}}, True),
    ({"Bool": {"aws:SecureTransport": "true"}}, True),
])
def test_moto_aws_lambda_layer_conditional_policy(aws, monkeypatch, condition, public):
    arn = _layer(aws)
    policy = {"Version": "2012-10-17", "Statement": {
        "Effect": "Allow", "Principal": {"AWS": "*"},
        "Action": "lambda:GetLayerVersion", "Resource": arn, "Condition": condition,
    }}
    monkeypatch.setattr(aws["lambda"], "get_layer_version_policy", lambda **kw: {"Policy": json.dumps(policy)})
    assert _found(_audit(aws)) == ([("aws_lambda_layer_version_public", "high", arn)] if public else [])


@pytest.mark.parametrize("require_tls", [True, False])
def test_moto_aws_rds_proxy_tls(aws, require_tls):
    _proxy(aws, require_tls=require_tls)
    rep = _audit(aws)
    assert rep["rds_proxies_checked"] == 1
    if require_tls:
        assert rep["findings"] == []
        assert rep["score"] == 100
    else:
        assert _found(rep) == [("aws_rds_proxy_tls_not_required", "medium", "svc-ops")]
        assert rep["score"] == 100 - 8


@pytest.mark.parametrize("logging", [True, False])
def test_moto_aws_redshift_audit_logging(aws, logging):
    _redshift(aws, logging=logging)
    rep = _audit(aws)
    assert rep["redshift_clusters_checked"] == 1
    if logging:
        assert rep["findings"] == []
        assert rep["score"] == 100
    else:
        assert _found(rep) == [("aws_redshift_audit_logging_disabled", "medium", "svc-ops")]
        assert rep["score"] == 100 - 8


def test_moto_aws_all_findings_combined(aws):
    _layer(aws, principal="*")
    _proxy(aws, require_tls=False)
    _redshift(aws, logging=False)
    rep = _audit(aws)
    assert len(rep["findings"]) == 3
    assert rep["score"] == 100 - 18 - 8 - 8
    assert rep["grade"] == "D"


@pytest.mark.parametrize("client,method,items,response_token,count", [
    ("lambda", "list_layers", "Layers", "NextMarker", "layer_versions_checked"),
    ("lambda", "list_layer_versions", "LayerVersions", "NextMarker", "layer_versions_checked"),
    ("rds", "describe_db_proxies", "DBProxies", "Marker", "rds_proxies_checked"),
    ("redshift", "describe_clusters", "Clusters", "Marker", "redshift_clusters_checked"),
])
def test_moto_aws_pagination(aws, monkeypatch, client, method, items, response_token, count):
    if method == "list_layer_versions":
        _layer(aws)
        _layer(aws, principal="*")
    else:
        _layer(aws, name="svc-ops-a")
        _layer(aws, principal="*", name="svc-ops-b")
    _proxy(aws, require_tls=True, name="svc-ops-a")
    _proxy(aws, require_tls=False, name="svc-ops-b")
    _redshift(aws, logging=True, name="svc-ops-a")
    _redshift(aws, logging=False, name="svc-ops-b")

    original = getattr(aws[client], method)
    calls = []

    def paged(**kw):
        offset = int(kw.pop("Marker", "0"))
        calls.append(offset)
        values = original(**kw).get(items) or []
        out = {items: values[offset:offset + 1]}
        if offset + 1 < len(values):
            out[response_token] = str(offset + 1)
        return out

    monkeypatch.setattr(aws[client], method, paged)
    rep = _audit(aws)
    assert 1 in calls
    assert rep[count] == 2
    assert {f["type"] for f in rep["findings"]} == {
        "aws_lambda_layer_version_public",
        "aws_rds_proxy_tls_not_required",
        "aws_redshift_audit_logging_disabled",
    }


@pytest.mark.parametrize("client,method", [
    ("lambda", "get_layer_version_policy"),
    ("rds", "describe_db_proxies"),
    ("redshift", "describe_logging_status"),
])
def test_moto_aws_access_denied_is_not_reported_clean(aws, monkeypatch, client, method):
    from botocore.exceptions import ClientError

    _layer(aws)
    _redshift(aws)
    _proxy(aws)

    def denied(**kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, method)

    monkeypatch.setattr(aws[client], method, denied)
    with pytest.raises(ClientError):
        _audit(aws)

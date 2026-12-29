import json

import pytest

from app.p4.sbom import (
    audit_aws_cognitoidpool_kmsgrants_ddbpolicy_posture,
    audit_elasticsearch_server_fleet_lifecycle,
    fetch_elasticsearch_release_lifecycle,
)

# Elasticsearch cycles 6 and 7 are published by major version only; no branch is LTS.
_ELASTICSEARCH_CYCLES = [
    {"cycle": "9.5", "eol": False, "latest": "9.5.9", "lts": False},
    {"cycle": "7", "eol": "2026-01-15", "latest": "7.17.29", "lts": False},
    {"cycle": "6", "eol": True, "latest": "6.8.23", "lts": False},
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


def test_elasticsearch_release_lifecycle_mocked_httpx(monkeypatch):
    calls = _mock_feed(monkeypatch, _ELASTICSEARCH_CYCLES)
    res = fetch_elasticsearch_release_lifecycle()
    assert res["schema"] == "mmit.server.elasticsearch_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/elasticsearch.json"
    assert calls == [("https://endoflife.date/api/elasticsearch.json", 10.0, False)]
    assert res["cycle_count"] == 3
    assert res["by_cycle"]["9.5"]["lts"] is False
    assert res["by_cycle"]["9.5"]["eol"] == ""
    assert res["by_cycle"]["7"]["eol"] == "2026-01-15"
    assert res["by_cycle"]["6"]["eol_flag"] is True


def test_elasticsearch_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    _mock_feed(monkeypatch, [], content=b"x" * 512_001)
    with pytest.raises(ValueError, match="elasticsearch_lifecycle_response_too_large"):
        fetch_elasticsearch_release_lifecycle()

    _mock_feed(monkeypatch, {"oops": 1})
    with pytest.raises(ValueError, match="elasticsearch_lifecycle_unexpected_payload"):
        fetch_elasticsearch_release_lifecycle()


def test_elasticsearch_fleet_lifecycle_clean(monkeypatch):
    calls = _mock_feed(monkeypatch, _ELASTICSEARCH_CYCLES)
    rep = audit_elasticsearch_server_fleet_lifecycle(
        [{"host": "192.0.2.70", "installed_version": "9.5.9"}],
        as_of_date="2026-12-28",
    )
    assert len(calls) == 1
    assert rep["hosts_audited"] == 1
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


def test_elasticsearch_fleet_lifecycle_findings(monkeypatch):
    _mock_feed(monkeypatch, _ELASTICSEARCH_CYCLES)
    cycles = fetch_elasticsearch_release_lifecycle()["by_cycle"]
    rep = audit_elasticsearch_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "9.5.1"},
            {"host": "198.51.100.61", "installed_version": "7.17.29"},
        ],
        by_cycle=cycles,
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"]) for f in rep["findings"]] == [
        ("elasticsearch_patch_drift", "high"),
        ("elasticsearch_eol_branch", "critical"),
    ]
    assert rep["score"] == 100 - 18 - 30

    floored = audit_elasticsearch_server_fleet_lifecycle(
        [
            {"host": "192.0.2.62", "installed_version": "7.17.29"},
            {"host": "198.51.100.63", "installed_version": "6.8.23"},
            {"host": "203.0.113.64", "installed_version": "5.6.0"},
            {"host": "203.0.113.65", "installed_version": "invalid"},
        ],
        by_cycle=cycles,
        as_of_date="2026-12-28",
    )
    assert [f["type"] for f in floored["findings"]] == [
        "elasticsearch_eol_branch",
        "elasticsearch_eol_branch",
        "elasticsearch_eol_or_unknown_cycle",
        "elasticsearch_eol_or_unknown_cycle",
    ]
    assert all(f["severity"] == "critical" for f in floored["findings"])
    assert floored["score"] == 0
    assert floored["grade"] == "F"


def test_elasticsearch_non_lts_flagged_when_feed_has_lts_branch(monkeypatch):
    feed = [
        {"cycle": "9.6", "eol": False, "latest": "9.6.0", "lts": False},
        {"cycle": "9.5", "eol": False, "latest": "9.5.9", "lts": "2025-01-01"},
    ]
    _mock_feed(monkeypatch, feed)
    rep = audit_elasticsearch_server_fleet_lifecycle(
        [
            {"host": "192.0.2.73", "installed_version": "9.5.9"},
            {"host": "198.51.100.74", "installed_version": "9.6.0"},
        ],
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"], f["cycle"]) for f in rep["findings"]] == [
        ("elasticsearch_non_lts_branch", "low", "9.6"),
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
        yield {name: boto3.client(name, region_name="us-east-1") for name in ("cognito-identity", "kms", "dynamodb")}


def _policy(statement):
    return json.dumps({"Version": "2012-10-17", "Statement": statement})


def _setup(aws, *, guest=False, external=False, external_ops=("Decrypt",), table_principal="arn:aws:iam::123456789012:role/svc-ops",
           condition=None, effect="Allow", no_policy=False):
    pool = aws["cognito-identity"].create_identity_pool(
        IdentityPoolName="ops-identity-pool", AllowUnauthenticatedIdentities=guest,
    )["IdentityPoolId"]
    kms = aws["kms"]
    kid = kms.create_key()["KeyMetadata"]["KeyId"]
    kms.create_grant(KeyId=kid, GranteePrincipal="arn:aws:iam::123456789012:role/svc-ops", Operations=["Decrypt"])
    if external:
        kms.create_grant(KeyId=kid, GranteePrincipal="arn:aws:iam::111122223333:root", Operations=list(external_ops))
    ddb = aws["dynamodb"]
    arn = ddb.create_table(
        TableName="ops-table",
        KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )["TableDescription"]["TableArn"]
    if not no_policy:
        stmt = {"Effect": effect, "Principal": table_principal, "Action": "dynamodb:GetItem", "Resource": arn}
        if condition is not None:
            stmt["Condition"] = condition
        ddb.put_resource_policy(ResourceArn=arn, Policy=_policy([stmt]))
    return pool, kid


def _audit(aws, **kwargs):
    return audit_aws_cognitoidpool_kmsgrants_ddbpolicy_posture(
        cognito_identity_client=aws["cognito-identity"],
        kms_client=aws["kms"],
        dynamodb_client=aws["dynamodb"],
        **kwargs,
    )


@pytest.mark.parametrize("no_policy", [False, True])
def test_moto_aws_cognitoidpool_kmsgrants_ddbpolicy_clean(aws, no_policy):
    _setup(aws, no_policy=no_policy)
    rep = _audit(aws)
    assert rep["schema"] == "mmit.server.aws_cognitoidpool_kmsgrants_ddbpolicy_posture.v1"
    assert (rep["identity_pools_checked"], rep["kms_keys_checked"], rep["tables_checked"]) == (1, 1, 1)
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


def test_moto_aws_cognitoidpool_finding_only(aws):
    pool, _ = _setup(aws, guest=True)
    rep = _audit(aws)
    assert [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]] == [
        ("aws_cognito_identity_pool_unauthenticated_access", "medium", pool),
    ]
    assert rep["score"] == 100 - 8


@pytest.mark.parametrize("ops,severity,penalty", [
    (("Decrypt",), "high", 18),
    (("CreateGrant",), "high", 18),
    (("DescribeKey",), "medium", 8),
])
def test_moto_aws_kmsgrants_finding_only(aws, ops, severity, penalty):
    _, kid = _setup(aws, external=True, external_ops=ops)
    rep = _audit(aws)
    assert [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]] == [
        ("aws_kms_grant_external_account", severity, kid),
    ]
    assert rep["findings"][0]["grantee_principal"] == "arn:aws:iam::111122223333:root"
    assert rep["score"] == 100 - penalty
    assert _audit(aws, trusted_account_ids=["111122223333"])["findings"] == []


@pytest.mark.parametrize("principal,condition", [
    ("*", None),
    ({"AWS": "*"}, None),
    ({"AWS": ["*"]}, {"Bool": {"aws:SecureTransport": "true"}}),
    ("*", {"IpAddress": {"aws:SourceIp": ["0.0.0.0/0"]}}),
])
def test_moto_aws_ddbpolicy_finding_only(aws, principal, condition):
    _setup(aws, table_principal=principal, condition=condition)
    rep = _audit(aws)
    assert [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]] == [
        ("aws_dynamodb_table_public_resource_policy", "high", "ops-table"),
    ]
    assert rep["score"] == 100 - 18


@pytest.mark.parametrize("condition,effect", [
    ({"IpAddress": {"aws:SourceIp": ["192.0.2.0/24"]}}, "Allow"),
    ({"StringEquals": {"aws:PrincipalOrgID": "o-example0001"}}, "Allow"),
    (None, "Deny"),
])
def test_moto_aws_ddbpolicy_restricted_or_deny_clean(aws, condition, effect):
    _setup(aws, table_principal="*", condition=condition, effect=effect)
    assert _audit(aws)["findings"] == []


def test_moto_aws_cognitoidpool_kmsgrants_ddbpolicy_all_findings(aws):
    _setup(aws, guest=True, external=True, table_principal="*")
    rep = _audit(aws)
    assert {f["type"] for f in rep["findings"]} == {
        "aws_cognito_identity_pool_unauthenticated_access",
        "aws_kms_grant_external_account",
        "aws_dynamodb_table_public_resource_policy",
    }
    assert rep["score"] == 100 - 8 - 18 - 18


@pytest.mark.parametrize("method,code", [
    ("describe_key", "AccessDeniedException"),
    ("get_resource_policy", "AccessDeniedException"),
])
def test_moto_aws_access_denied_is_not_reported_clean(aws, monkeypatch, method, code):
    _setup(aws)
    from botocore.exceptions import ClientError

    client = aws["kms"] if method == "describe_key" else aws["dynamodb"]

    def denied(**kwargs):
        raise ClientError({"Error": {"Code": code, "Message": "Denied"}}, method)

    monkeypatch.setattr(client, method, denied)
    with pytest.raises(ClientError):
        _audit(aws)

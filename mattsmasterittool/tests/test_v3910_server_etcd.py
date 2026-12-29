import json

import pytest

from app.p4.patching import (
    audit_aws_kinesispolicies_sesidentities_efsaccesspoints_posture,
    audit_etcd_server_fleet_lifecycle,
    fetch_etcd_release_lifecycle,
)

_ETCD_CYCLES = [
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
        return _FakeResp(_ETCD_CYCLES if payload is None else payload)

    monkeypatch.setattr(httpx, "get", fake_get)
    return calls


def test_etcd_release_lifecycle_mocked_httpx(monkeypatch):
    calls = _mock_feed(monkeypatch)
    res = fetch_etcd_release_lifecycle()
    assert res["schema"] == "mmit.server.etcd_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/etcd.json"
    assert calls == [("https://endoflife.date/api/etcd.json", 10.0, False)]
    assert res["cycle_count"] == 4
    assert res["by_cycle"]["9.1"]["lts"] is True
    assert res["by_cycle"]["7.0"]["eol"] == ""
    assert res["by_cycle"]["7.0"]["eol_flag"] is True


def test_etcd_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    import httpx

    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: _FakeResp([], content=b"x" * 512_001))
    with pytest.raises(ValueError, match="etcd_lifecycle_response_too_large"):
        fetch_etcd_release_lifecycle()

    _mock_feed(monkeypatch, {"oops": 1})
    with pytest.raises(ValueError, match="etcd_lifecycle_unexpected_payload"):
        fetch_etcd_release_lifecycle()


@pytest.mark.parametrize("status", [302, 503])
def test_etcd_release_lifecycle_http_errors(monkeypatch, status):
    import httpx

    response = httpx.Response(status, request=httpx.Request("GET", "https://endoflife.date/api/etcd.json"))
    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: response)
    with pytest.raises(httpx.HTTPStatusError):
        fetch_etcd_release_lifecycle()


def test_etcd_fleet_lifecycle_clean(monkeypatch):
    calls = _mock_feed(monkeypatch)
    rep = audit_etcd_server_fleet_lifecycle(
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


def test_etcd_fleet_lifecycle_findings(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_etcd_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "9.1.12"},
            {"host": "198.51.100.61", "installed_version": "9.1.2"},
            {"host": "203.0.113.62", "installed_version": "9.0.4"},
            {"host": "192.0.2.63", "installed_version": "8.0.2"},
        ],
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"]) for f in rep["findings"]] == [
        ("etcd_patch_drift", "high"),
        ("etcd_non_lts_branch", "low"),
        ("etcd_eol_branch", "critical"),
    ]
    assert rep["score"] == 100 - 18 - 3 - 30


def test_etcd_fleet_lifecycle_floor_and_unknown(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_etcd_server_fleet_lifecycle(
        [
            {"host": "192.0.2.64", "installed_version": "7.0.3"},
            {"host": "192.0.2.65", "installed_version": "6.0.1"},
            {"host": "198.51.100.66", "installed_version": "8.0.2"},
            {"host": "203.0.113.67", "installed_version": "unknown"},
        ],
        as_of_date="2026-12-28",
    )
    assert [f["type"] for f in rep["findings"]] == [
        "etcd_eol_branch",
        "etcd_eol_or_unknown_cycle",
        "etcd_eol_branch",
        "etcd_eol_or_unknown_cycle",
    ]
    assert rep["score"] == 0
    assert rep["grade"] == "F"


@pytest.mark.parametrize("omit_lts", [False, True])
def test_etcd_non_lts_skipped_when_feed_has_no_lts_branch(monkeypatch, omit_lts):
    feed = [dict(item, lts=False) for item in _ETCD_CYCLES]
    if omit_lts:
        for item in feed:
            item.pop("lts")
    _mock_feed(monkeypatch, feed)
    rep = audit_etcd_server_fleet_lifecycle(
        [{"host": "198.51.100.74", "installed_version": "9.0.4"}],
        as_of_date="2026-12-28",
    )
    assert rep["findings"] == []
    assert rep["score"] == 100


_ACCOUNT = "123456789012"
_OWNER = {"AWS": f"arn:aws:iam::{_ACCOUNT}:root"}
_IDENTITY = "svc-ops.example.com"


@pytest.fixture
def aws(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with moto.mock_aws():
        yield {name: boto3.client(name, region_name="us-east-1") for name in ("kinesis", "sesv2", "efs")}


def _add_stream(aws, name="svc-ops"):
    kinesis = aws["kinesis"]
    kinesis.create_stream(StreamName=name, ShardCount=1)
    return kinesis.describe_stream_summary(StreamName=name)["StreamDescriptionSummary"]["StreamARN"]


def _add_efs_access_point(aws, file_system, **kwargs):
    return aws["efs"].create_access_point(FileSystemId=file_system, **kwargs)["AccessPointArn"]


_RESTRICTED_ROOT = {
    "Path": "/svc-ops",
    "CreationInfo": {"OwnerUid": 1000, "OwnerGid": 1000, "Permissions": "750"},
}


def _setup(aws):
    stream = _add_stream(aws)
    aws["sesv2"].create_email_identity(EmailIdentity=_IDENTITY)
    fs = aws["efs"].create_file_system(CreationToken="svc-ops", Encrypted=True)["FileSystemId"]
    access_point = _add_efs_access_point(
        aws, fs, PosixUser={"Uid": 1000, "Gid": 1000}, RootDirectory=_RESTRICTED_ROOT,
    )
    return {"stream": stream, "file_system": fs, "access_point": access_point}


def _policy(action, resource, principal, *, condition=None, effect="Allow"):
    statement = {"Effect": effect, "Principal": principal, "Action": action, "Resource": resource}
    if condition is not None:
        statement["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [statement]})


def _kinesis_policy(aws, stream, principal, **kwargs):
    aws["kinesis"].put_resource_policy(
        ResourceARN=stream,
        Policy=_policy(["kinesis:GetRecords", "kinesis:PutRecord"], stream, principal, **kwargs),
    )


def _ses_policy(aws, principal, *, identity=_IDENTITY, **kwargs):
    aws["sesv2"].create_email_identity_policy(
        EmailIdentity=identity,
        PolicyName="svc-ops",
        Policy=_policy(
            "ses:SendEmail", f"arn:aws:ses:us-east-1:{_ACCOUNT}:identity/{identity}", principal, **kwargs,
        ),
    )


def _audit(aws):
    return audit_aws_kinesispolicies_sesidentities_efsaccesspoints_posture(
        kinesis_client=aws["kinesis"], sesv2_client=aws["sesv2"], efs_client=aws["efs"],
    )


def _found(rep):
    return [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]]


def test_moto_aws_kinesispolicies_sesidentities_efsaccesspoints_empty(aws):
    rep = _audit(aws)
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert (rep["kinesis_streams_checked"], rep["email_identities_checked"], rep["efs_access_points_checked"]) == (0, 0, 0)


@pytest.mark.parametrize("mode", ["missing", "owner", "organization", "account", "deny"])
def test_moto_aws_kinesis_policy_clean(aws, mode):
    resources = _setup(aws)
    if mode == "owner":
        _kinesis_policy(aws, resources["stream"], _OWNER)
    elif mode in ("organization", "account"):
        key, value = ("aws:PrincipalOrgID", "o-example") if mode == "organization" else ("aws:PrincipalAccount", _ACCOUNT)
        _kinesis_policy(aws, resources["stream"], "*", condition={"StringEquals": {key: value}})
    elif mode == "deny":
        _kinesis_policy(aws, resources["stream"], "*", effect="Deny")
    rep = _audit(aws)
    assert rep["schema"] == "mmit.server.aws_kinesispolicies_sesidentities_efsaccesspoints_posture.v1"
    assert rep["environment_tier"] == "sandbox"
    assert (rep["kinesis_streams_checked"], rep["email_identities_checked"], rep["efs_access_points_checked"]) == (1, 1, 1)
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


@pytest.mark.parametrize("principal,condition", [
    ("*", None),
    ({"AWS": ["*"]}, None),
    ("*", {"StringLike": {"aws:PrincipalArn": "*"}}),
    ("*", {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}}),
])
def test_moto_aws_kinesis_policy_finding_only(aws, principal, condition):
    resources = _setup(aws)
    _kinesis_policy(aws, resources["stream"], principal, condition=condition)
    rep = _audit(aws)
    assert _found(rep) == [("aws_kinesis_stream_public_policy", "high", resources["stream"])]
    assert rep["findings"][0]["region"] == "us-east-1"
    assert rep["score"] == 100 - 18


@pytest.mark.parametrize("mode", ["missing", "owner", "organization", "source_ip", "deny"])
def test_moto_aws_ses_identity_clean(aws, mode):
    _setup(aws)
    if mode == "owner":
        _ses_policy(aws, _OWNER)
    elif mode == "organization":
        _ses_policy(aws, "*", condition={"StringEquals": {"aws:PrincipalOrgID": "o-example"}})
    elif mode == "source_ip":
        _ses_policy(aws, "*", condition={"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}})
    elif mode == "deny":
        _ses_policy(aws, "*", effect="Deny")
    rep = _audit(aws)
    assert rep["email_identities_checked"] == 1
    assert rep["findings"] == []
    assert rep["score"] == 100


@pytest.mark.parametrize("principal,condition", [
    ("*", None),
    ({"AWS": "*"}, None),
    ("*", {"IpAddress": {"aws:SourceIp": "::/0"}}),
])
def test_moto_aws_ses_identity_finding_only(aws, principal, condition):
    _setup(aws)
    _ses_policy(aws, principal, condition=condition)
    rep = _audit(aws)
    assert _found(rep) == [("aws_ses_email_identity_public_policy", "high", _IDENTITY)]
    assert rep["findings"][0]["policies"] == ["svc-ops"]
    assert rep["score"] == 100 - 18


def test_moto_aws_efs_access_point_clean(aws):
    resources = _setup(aws)
    _add_efs_access_point(
        aws, resources["file_system"],
        PosixUser={"Uid": 2000, "Gid": 2000, "SecondaryGids": [3000]},
        RootDirectory=_RESTRICTED_ROOT,
    )
    rep = _audit(aws)
    assert rep["efs_access_points_checked"] == 2
    assert rep["findings"] == []
    assert rep["score"] == 100


@pytest.mark.parametrize("settings,kind,severity,penalty", [
    ({}, "aws_efs_access_point_identity_not_enforced", "medium", 8),
    ({"RootDirectory": _RESTRICTED_ROOT}, "aws_efs_access_point_identity_not_enforced", "medium", 8),
    ({"PosixUser": {"Uid": 0, "Gid": 1000}, "RootDirectory": _RESTRICTED_ROOT},
     "aws_efs_access_point_root_identity", "medium", 8),
    ({"PosixUser": {"Uid": 1000, "Gid": 0}, "RootDirectory": _RESTRICTED_ROOT},
     "aws_efs_access_point_root_identity", "medium", 8),
    ({"PosixUser": {"Uid": 1000, "Gid": 1000, "SecondaryGids": [0]}, "RootDirectory": _RESTRICTED_ROOT},
     "aws_efs_access_point_root_identity", "medium", 8),
    ({"PosixUser": {"Uid": 1000, "Gid": 1000}},
     "aws_efs_access_point_unrestricted_root_directory", "low", 3),
])
def test_moto_aws_efs_access_point_finding_only(aws, settings, kind, severity, penalty):
    resources = _setup(aws)
    access_point = _add_efs_access_point(aws, resources["file_system"], **settings)
    rep = _audit(aws)
    assert _found(rep) == [(kind, severity, access_point)]
    assert rep["findings"][0]["file_system_id"] == resources["file_system"]
    assert rep["score"] == 100 - penalty


def test_moto_aws_kinesispolicies_sesidentities_efsaccesspoints_all_findings(aws):
    resources = _setup(aws)
    _kinesis_policy(aws, resources["stream"], "*")
    _ses_policy(aws, "*")
    _add_efs_access_point(aws, resources["file_system"])
    rep = _audit(aws)
    assert {f["type"] for f in rep["findings"]} == {
        "aws_kinesis_stream_public_policy",
        "aws_ses_email_identity_public_policy",
        "aws_efs_access_point_identity_not_enforced",
    }
    assert rep["score"] == 100 - 18 - 18 - 8


@pytest.mark.parametrize("legacy", [False, True])
def test_moto_aws_kinesispolicies_sesidentities_efsaccesspoints_pagination(aws, monkeypatch, legacy):
    resources = _setup(aws)
    second_stream = _add_stream(aws, "svc-ops-second")
    _kinesis_policy(aws, second_stream, "*")
    second_identity = "svc-ops-second.example.com"
    aws["sesv2"].create_email_identity(EmailIdentity=second_identity)
    _ses_policy(aws, "*", identity=second_identity)
    second_ap = _add_efs_access_point(aws, resources["file_system"])

    def paged(client, method_name, field):
        original = getattr(client, method_name)
        seen = []

        def call(**kw):
            offset = int(kw.pop("NextToken", "0"))
            seen.append(offset)
            items = original(**kw).get(field) or []
            out = {field: items[offset:offset + 1]}
            if offset + 1 < len(items):
                out["NextToken"] = str(offset + 1)
            return out

        monkeypatch.setattr(client, method_name, call)
        return seen

    kinesis = aws["kinesis"]
    original_streams = kinesis.list_streams
    stream_pages = []

    def stream_call(**kw):
        data = original_streams()
        summaries = sorted(data["StreamSummaries"], key=lambda s: s["StreamName"])
        names = [s["StreamName"] for s in summaries]
        if "ExclusiveStartStreamName" in kw:
            offset = names.index(kw["ExclusiveStartStreamName"]) + 1
        else:
            offset = int(kw.get("NextToken", "0"))
        stream_pages.append(offset)
        more = offset + 1 < len(summaries)
        out = {"StreamNames": names[offset:offset + 1], "HasMoreStreams": more}
        if not legacy:
            out["StreamSummaries"] = summaries[offset:offset + 1]
            if more:
                out["NextToken"] = str(offset + 1)
        return out

    monkeypatch.setattr(kinesis, "list_streams", stream_call)
    identity_pages = paged(aws["sesv2"], "list_email_identities", "EmailIdentities")
    access_pages = paged(aws["efs"], "describe_access_points", "AccessPoints")
    rep = _audit(aws)
    assert (rep["kinesis_streams_checked"], rep["email_identities_checked"], rep["efs_access_points_checked"]) == (2, 2, 2)
    assert {f["resource_id"] for f in rep["findings"]} == {second_stream, second_identity, second_ap}
    assert stream_pages == identity_pages == access_pages == [0, 1]


@pytest.mark.parametrize("client,method", [
    ("kinesis", "list_streams"),
    ("sesv2", "list_email_identities"),
    ("efs", "describe_access_points"),
])
def test_moto_aws_repeated_pagination_token_fails(aws, monkeypatch, client, method):
    monkeypatch.setattr(aws[client], method, lambda **kwargs: {"NextToken": "repeat"})
    with pytest.raises(RuntimeError, match="aws_pagination_repeated_token"):
        _audit(aws)


@pytest.mark.parametrize("client,method", [
    ("kinesis", "list_streams"),
    ("kinesis", "get_resource_policy"),
    ("sesv2", "list_email_identities"),
    ("sesv2", "get_email_identity_policies"),
    ("efs", "describe_access_points"),
])
def test_moto_aws_access_denied_is_not_reported_clean(aws, monkeypatch, client, method):
    _setup(aws)
    from botocore.exceptions import ClientError

    def denied(**kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, method)

    monkeypatch.setattr(aws[client], method, denied)
    with pytest.raises(ClientError):
        _audit(aws)


def test_moto_aws_malformed_policy_is_not_reported_clean(aws, monkeypatch):
    _setup(aws)
    monkeypatch.setattr(aws["kinesis"], "get_resource_policy", lambda **kwargs: {"Policy": "[]"})
    with pytest.raises(ValueError, match="aws_resource_policy_unexpected_payload"):
        _audit(aws)

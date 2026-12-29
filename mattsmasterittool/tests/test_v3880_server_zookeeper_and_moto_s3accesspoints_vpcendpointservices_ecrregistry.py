import json

import pytest

from app.p4.patching import (
    audit_aws_s3accesspoints_vpcendpointservices_ecrregistry_posture,
    audit_zookeeper_server_fleet_lifecycle,
    fetch_zookeeper_release_lifecycle,
)

_ZOOKEEPER_CYCLES = [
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
        return _FakeResp(_ZOOKEEPER_CYCLES if payload is None else payload)

    monkeypatch.setattr(httpx, "get", fake_get)
    return calls


def test_zookeeper_release_lifecycle_mocked_httpx(monkeypatch):
    calls = _mock_feed(monkeypatch)
    res = fetch_zookeeper_release_lifecycle()
    assert res["schema"] == "mmit.server.zookeeper_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/zookeeper.json"
    assert calls == [("https://endoflife.date/api/zookeeper.json", 10.0, False)]
    assert res["cycle_count"] == 4
    assert res["by_cycle"]["9.1"]["lts"] is True
    assert res["by_cycle"]["7.0"]["eol"] == ""
    assert res["by_cycle"]["7.0"]["eol_flag"] is True


def test_zookeeper_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    import httpx

    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: _FakeResp([], content=b"x" * 512_001))
    with pytest.raises(ValueError, match="zookeeper_lifecycle_response_too_large"):
        fetch_zookeeper_release_lifecycle()

    _mock_feed(monkeypatch, {"oops": 1})
    with pytest.raises(ValueError, match="zookeeper_lifecycle_unexpected_payload"):
        fetch_zookeeper_release_lifecycle()


@pytest.mark.parametrize("status", [302, 503])
def test_zookeeper_release_lifecycle_http_errors(monkeypatch, status):
    import httpx

    response = httpx.Response(status, request=httpx.Request("GET", "https://endoflife.date/api/zookeeper.json"))
    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: response)
    with pytest.raises(httpx.HTTPStatusError):
        fetch_zookeeper_release_lifecycle()


def test_zookeeper_fleet_lifecycle_clean(monkeypatch):
    calls = _mock_feed(monkeypatch)
    rep = audit_zookeeper_server_fleet_lifecycle(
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


def test_zookeeper_fleet_lifecycle_findings(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_zookeeper_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "9.1.12"},
            {"host": "198.51.100.61", "installed_version": "9.1.2"},
            {"host": "203.0.113.62", "installed_version": "9.0.4"},
            {"host": "192.0.2.63", "installed_version": "8.0.2"},
        ],
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"]) for f in rep["findings"]] == [
        ("zookeeper_patch_drift", "high"),
        ("zookeeper_non_lts_branch", "low"),
        ("zookeeper_eol_branch", "critical"),
    ]
    assert rep["score"] == 100 - 18 - 3 - 30


def test_zookeeper_fleet_lifecycle_floor_and_unknown(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_zookeeper_server_fleet_lifecycle(
        [
            {"host": "192.0.2.64", "installed_version": "7.0.3"},
            {"host": "192.0.2.65", "installed_version": "6.0.1"},
            {"host": "198.51.100.66", "installed_version": "8.0.2"},
            {"host": "203.0.113.67", "installed_version": "unknown"},
        ],
        as_of_date="2026-12-28",
    )
    assert [f["type"] for f in rep["findings"]] == [
        "zookeeper_eol_branch",
        "zookeeper_eol_or_unknown_cycle",
        "zookeeper_eol_branch",
        "zookeeper_eol_or_unknown_cycle",
    ]
    assert rep["score"] == 0
    assert rep["grade"] == "F"


@pytest.mark.parametrize("omit_lts", [False, True])
def test_zookeeper_non_lts_skipped_when_feed_has_no_lts_branch(monkeypatch, omit_lts):
    feed = [dict(item, lts=False) for item in _ZOOKEEPER_CYCLES]
    if omit_lts:
        for item in feed:
            item.pop("lts")
    _mock_feed(monkeypatch, feed)
    rep = audit_zookeeper_server_fleet_lifecycle(
        [{"host": "198.51.100.74", "installed_version": "9.0.4"}],
        as_of_date="2026-12-28",
    )
    assert rep["findings"] == []
    assert rep["score"] == 100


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
        yield {name: boto3.client(name, region_name="us-east-1") for name in ("s3control", "s3", "ec2", "ecr", "elbv2")}


def _setup(aws, *, restricted=False):
    s3control = aws["s3control"]
    aws["s3"].create_bucket(Bucket="svc-ops-data")
    block = {key: restricted for key in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")}

    def add_access_point(name="svc-ops"):
        arn = s3control.create_access_point(
            AccountId=_ACCOUNT, Name=name, Bucket="svc-ops-data", PublicAccessBlockConfiguration=block,
        )["AccessPointArn"]
        return arn

    access_point = add_access_point()
    ec2 = aws["ec2"]
    vpc = ec2.create_vpc(CidrBlock="192.0.2.0/24")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="192.0.2.0/25")["Subnet"]["SubnetId"]

    def add_endpoint_service(name="svc-ops", acceptance=True):
        lb = aws["elbv2"].create_load_balancer(Name=name, Type="network", Subnets=[subnet])
        arn = lb["LoadBalancers"][0]["LoadBalancerArn"]
        service = ec2.create_vpc_endpoint_service_configuration(
            NetworkLoadBalancerArns=[arn], AcceptanceRequired=acceptance,
        )["ServiceConfiguration"]["ServiceId"]
        ec2.modify_vpc_endpoint_service_permissions(
            ServiceId=service, AddAllowedPrincipals=[f"arn:aws:iam::{_ACCOUNT}:root"],
        )
        return service

    service = add_endpoint_service()
    return {
        "access_point": access_point,
        "service": service,
        "add_access_point": add_access_point,
        "add_endpoint_service": add_endpoint_service,
    }


def _s3_policy(aws, principal, *, name="svc-ops", condition=None, effect="Allow"):
    statement = {
        "Effect": effect,
        "Principal": principal,
        "Action": "s3:GetObject",
        "Resource": f"arn:aws:s3:us-east-1:{_ACCOUNT}:accesspoint/{name}/object/*",
    }
    if condition is not None:
        statement["Condition"] = condition
    aws["s3control"].put_access_point_policy(
        AccountId=_ACCOUNT, Name=name,
        Policy=json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    )


def _ecr_policy(aws, principal, *, condition=None):
    statement = {
        "Sid": "svc-ops",
        "Effect": "Allow",
        "Principal": principal,
        "Action": ["ecr:ReplicateImage", "ecr:CreateRepository"],
        "Resource": [f"arn:aws:ecr:us-east-1:{_ACCOUNT}:repository/*"],
    }
    if condition is not None:
        statement["Condition"] = condition
    aws["ecr"].put_registry_policy(policyText=json.dumps({"Version": "2012-10-17", "Statement": [statement]}))


def _audit(aws):
    return audit_aws_s3accesspoints_vpcendpointservices_ecrregistry_posture(
        s3control_client=aws["s3control"], ec2_client=aws["ec2"], ecr_client=aws["ecr"],
        account_id=_ACCOUNT,
    )


def _found(rep):
    return [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]]


@pytest.mark.parametrize("mode", ["missing", "owner", "organization", "account"])
def test_moto_aws_s3accesspoints_vpcendpointservices_ecrregistry_clean(aws, mode):
    _setup(aws)
    if mode != "missing":
        principal = _OWNER
        condition = None
        if mode == "organization":
            principal = "*"
            condition = {"StringEquals": {"aws:PrincipalOrgID": "o-example"}}
        elif mode == "account":
            principal = "*"
            condition = {"StringEquals": {"aws:PrincipalAccount": _ACCOUNT}}
        _s3_policy(aws, principal, condition=condition)
        _ecr_policy(aws, principal, condition=condition)
    rep = _audit(aws)
    assert rep["schema"] == "mmit.server.aws_s3accesspoints_vpcendpointservices_ecrregistry_posture.v1"
    assert rep["environment_tier"] == "sandbox"
    assert (rep["access_points_checked"], rep["endpoint_services_checked"], rep["registries_checked"]) == (1, 1, 1)
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


@pytest.mark.parametrize("principal,restricted,severity,penalty", [
    ("*", False, "high", 18),
    ({"AWS": ["*"]}, False, "high", 18),
    ("*", True, "low", 3),
])
def test_moto_aws_s3accesspoints_finding_only(aws, principal, restricted, severity, penalty):
    resources = _setup(aws, restricted=restricted)
    _s3_policy(aws, principal)
    rep = _audit(aws)
    assert _found(rep) == [("aws_s3_access_point_public_policy", severity, resources["access_point"])]
    assert rep["findings"][0]["public_access_restricted"] is restricted
    assert rep["score"] == 100 - penalty


def test_moto_aws_s3accesspoints_deny_is_clean(aws):
    _setup(aws)
    _s3_policy(aws, "*", effect="Deny")
    assert _audit(aws)["findings"] == []


@pytest.mark.parametrize("acceptance,severity,penalty", [(False, "high", 18), (True, "medium", 8)])
def test_moto_aws_vpcendpointservices_finding_only(aws, acceptance, severity, penalty):
    resources = _setup(aws)
    service = resources["add_endpoint_service"](name="svc-ops-second", acceptance=acceptance)
    aws["ec2"].modify_vpc_endpoint_service_permissions(ServiceId=service, AddAllowedPrincipals=["*"])
    rep = _audit(aws)
    assert _found(rep) == [("aws_vpc_endpoint_service_open_to_any_principal", severity, service)]
    assert rep["findings"][0]["acceptance_required"] is acceptance
    assert rep["score"] == 100 - penalty


@pytest.mark.parametrize("condition", [
    None,
    {"StringLike": {"aws:PrincipalArn": "*"}},
    {"IpAddress": {"aws:SourceIp": "0.0.0.0/0"}},
])
def test_moto_aws_ecrregistry_finding_only(aws, condition):
    _setup(aws)
    _ecr_policy(aws, "*", condition=condition)
    rep = _audit(aws)
    assert _found(rep) == [("aws_ecr_registry_policy_public", "high", _ACCOUNT)]
    assert rep["score"] == 100 - 18


def test_moto_aws_s3accesspoints_vpcendpointservices_ecrregistry_all_findings(aws):
    resources = _setup(aws)
    _s3_policy(aws, "*")
    service = resources["add_endpoint_service"](name="svc-ops-second", acceptance=False)
    aws["ec2"].modify_vpc_endpoint_service_permissions(ServiceId=service, AddAllowedPrincipals=["*"])
    _ecr_policy(aws, {"AWS": "*"})
    rep = _audit(aws)
    assert {f["type"] for f in rep["findings"]} == {
        "aws_s3_access_point_public_policy",
        "aws_vpc_endpoint_service_open_to_any_principal",
        "aws_ecr_registry_policy_public",
    }
    assert rep["score"] == 100 - 18 - 18 - 18


def test_moto_aws_s3accesspoints_vpcendpointservices_pagination(aws, monkeypatch):
    resources = _setup(aws)
    second_ap = resources["add_access_point"](name="svc-ops-second")
    _s3_policy(aws, "*", name="svc-ops-second")
    second_service = resources["add_endpoint_service"](name="svc-ops-second", acceptance=True)
    aws["ec2"].modify_vpc_endpoint_service_permissions(ServiceId=second_service, AddAllowedPrincipals=["*"])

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

    ap_pages = paged(aws["s3control"], "list_access_points", "AccessPointList")
    service_pages = paged(aws["ec2"], "describe_vpc_endpoint_service_configurations", "ServiceConfigurations")
    permission_pages = paged(aws["ec2"], "describe_vpc_endpoint_service_permissions", "AllowedPrincipals")
    rep = _audit(aws)
    assert rep["access_points_checked"] == 2
    assert rep["endpoint_services_checked"] == 2
    assert {f["resource_id"] for f in rep["findings"]} == {second_ap, second_service}
    assert ap_pages == [0, 1]
    assert service_pages == [0, 1]
    assert 1 in permission_pages


@pytest.mark.parametrize("client,method", [
    ("s3control", "list_access_points"),
    ("s3control", "get_access_point_policy"),
    ("ec2", "describe_vpc_endpoint_service_permissions"),
    ("ecr", "get_registry_policy"),
])
def test_moto_aws_access_denied_is_not_reported_clean(aws, monkeypatch, client, method):
    _setup(aws)
    from botocore.exceptions import ClientError

    def denied(**kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, method)

    monkeypatch.setattr(aws[client], method, denied)
    with pytest.raises(ClientError):
        _audit(aws)


def test_moto_aws_requires_account_id(aws):
    with pytest.raises(ValueError, match="aws_account_id_required"):
        audit_aws_s3accesspoints_vpcendpointservices_ecrregistry_posture(
            s3control_client=aws["s3control"], ec2_client=aws["ec2"], ecr_client=aws["ecr"], account_id="",
        )

import json

import pytest

from app.p4.patching import (
    audit_aws_s3accountblock_ecspublicip_rdsclustersnap_posture,
    audit_keycloak_server_fleet_lifecycle,
    fetch_keycloak_release_lifecycle,
)

_KEYCLOAK_CYCLES = [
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
        return _FakeResp(_KEYCLOAK_CYCLES if payload is None else payload)

    monkeypatch.setattr(httpx, "get", fake_get)
    return calls


def test_keycloak_release_lifecycle_mocked_httpx(monkeypatch):
    calls = _mock_feed(monkeypatch)
    res = fetch_keycloak_release_lifecycle()
    assert res["schema"] == "mmit.server.keycloak_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/keycloak.json"
    assert calls == [("https://endoflife.date/api/keycloak.json", 10.0, False)]
    assert res["cycle_count"] == 4
    assert res["by_cycle"]["9.1"]["lts"] is True
    assert res["by_cycle"]["7.0"]["eol"] == ""
    assert res["by_cycle"]["7.0"]["eol_flag"] is True


def test_keycloak_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    import httpx

    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: _FakeResp([], content=b"x" * 512_001))
    with pytest.raises(ValueError, match="keycloak_lifecycle_response_too_large"):
        fetch_keycloak_release_lifecycle()

    _mock_feed(monkeypatch, {"oops": 1})
    with pytest.raises(ValueError, match="keycloak_lifecycle_unexpected_payload"):
        fetch_keycloak_release_lifecycle()


def test_keycloak_fleet_lifecycle_clean(monkeypatch):
    calls = _mock_feed(monkeypatch)
    rep = audit_keycloak_server_fleet_lifecycle(
        [{"host": "192.0.2.70", "installed_version": "9.1.2"}],
        as_of_date="2026-12-28",
    )
    assert len(calls) == 1
    assert rep["hosts_audited"] == 1
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


def test_keycloak_fleet_lifecycle_findings(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_keycloak_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "9.1.2"},
            {"host": "198.51.100.61", "installed_version": "9.1.0"},
            {"host": "203.0.113.62", "installed_version": "9.0.4"},
            {"host": "192.0.2.63", "installed_version": "8.0.2"},
        ],
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"]) for f in rep["findings"]] == [
        ("keycloak_patch_drift", "high"),
        ("keycloak_non_lts_branch", "low"),
        ("keycloak_eol_branch", "critical"),
    ]
    assert rep["score"] == 100 - 18 - 3 - 30


def test_keycloak_fleet_lifecycle_floor_and_unknown(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_keycloak_server_fleet_lifecycle(
        [
            {"host": "192.0.2.64", "installed_version": "7.0.3"},
            {"host": "192.0.2.65", "installed_version": "6.0.1"},
            {"host": "198.51.100.66", "installed_version": "8.0.2"},
            {"host": "203.0.113.67", "installed_version": "unknown"},
        ],
        as_of_date="2026-12-28",
    )
    assert [f["type"] for f in rep["findings"]] == [
        "keycloak_eol_branch",
        "keycloak_eol_or_unknown_cycle",
        "keycloak_eol_branch",
        "keycloak_eol_or_unknown_cycle",
    ]
    assert rep["score"] == 0
    assert rep["grade"] == "F"


def test_keycloak_non_lts_skipped_when_feed_has_no_lts_branch(monkeypatch):
    _mock_feed(monkeypatch, [dict(item, lts=False) for item in _KEYCLOAK_CYCLES])
    rep = audit_keycloak_server_fleet_lifecycle(
        [{"host": "198.51.100.74", "installed_version": "9.0.4"}],
        as_of_date="2026-12-28",
    )
    assert rep["findings"] == []
    assert rep["score"] == 100


_ACCOUNT = "123456789012"
_BLOCK_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


@pytest.fixture
def aws(monkeypatch):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with moto.mock_aws():
        yield {name: boto3.client(name, region_name="us-east-1") for name in ("s3control", "ecs", "rds", "ec2")}


def _setup(aws, *, s3="enabled", public_ip="DISABLED", restore=None, strategy="REPLICA"):
    if s3 != "missing":
        cfg = {key: True for key in _BLOCK_KEYS}
        if s3 == "disabled":
            cfg = {key: False for key in _BLOCK_KEYS}
        elif s3 in _BLOCK_KEYS:
            cfg[s3] = False
        aws["s3control"].put_public_access_block(AccountId=_ACCOUNT, PublicAccessBlockConfiguration=cfg)

    ec2 = aws["ec2"]
    vpc = ec2.create_vpc(CidrBlock="192.0.2.0/24")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="192.0.2.0/25")["Subnet"]["SubnetId"]
    ecs = aws["ecs"]
    ecs.create_cluster(clusterName="svc-ops")
    ecs.register_task_definition(
        family="svc-ops", requiresCompatibilities=["FARGATE"], networkMode="awsvpc",
        cpu="256", memory="512",
        containerDefinitions=[{"name": "svc-ops", "image": "example.com/svc-ops:1"}],
    )

    def create_ecs(name="svc-ops", strategy_name=strategy):
        kw = {"desiredCount": 0} if strategy_name == "REPLICA" else {}
        return ecs.create_service(
            cluster="svc-ops", serviceName=name, taskDefinition="svc-ops",
            launchType="FARGATE", schedulingStrategy=strategy_name,
            networkConfiguration={"awsvpcConfiguration": {"subnets": [subnet], "assignPublicIp": public_ip}},
            **kw,
        )["service"]["serviceArn"]

    service_arn = create_ecs()

    rds = aws["rds"]
    rds.create_db_cluster(
        DBClusterIdentifier="svc-ops", Engine="aurora-mysql",
        MasterUsername="svcops", MasterUserPassword="placeholder-value",
    )
    rds.create_db_cluster_snapshot(DBClusterSnapshotIdentifier="svc-ops-snap", DBClusterIdentifier="svc-ops")
    if restore:
        rds.modify_db_cluster_snapshot_attribute(
            DBClusterSnapshotIdentifier="svc-ops-snap", AttributeName="restore", ValuesToAdd=[restore],
        )
    return {"service_arn": service_arn, "create_ecs": create_ecs}


def _audit(aws):
    return audit_aws_s3accountblock_ecspublicip_rdsclustersnap_posture(
        s3control_client=aws["s3control"], ecs_client=aws["ecs"], rds_client=aws["rds"],
        account_id=_ACCOUNT,
    )


def _found(rep):
    return [(f["type"], f["severity"], f["resource_id"]) for f in rep["findings"]]


@pytest.mark.parametrize("restore", [None, "111122223333"])
def test_moto_aws_s3accountblock_ecspublicip_rdsclustersnap_clean(aws, restore):
    _setup(aws, restore=restore)
    rep = _audit(aws)
    assert rep["schema"] == "mmit.server.aws_s3accountblock_ecspublicip_rdsclustersnap_posture.v1"
    assert (rep["accounts_checked"], rep["services_checked"], rep["cluster_snapshots_checked"]) == (1, 1, 1)
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


@pytest.mark.parametrize("s3,severity,penalty", [
    ("missing", "high", 18),
    ("disabled", "high", 18),
    ("RestrictPublicBuckets", "medium", 8),
])
def test_moto_aws_s3accountblock_finding_only(aws, s3, severity, penalty):
    _setup(aws, s3=s3)
    rep = _audit(aws)
    assert _found(rep) == [("aws_s3_account_public_access_block_incomplete", severity, _ACCOUNT)]
    expected = [s3] if s3 in _BLOCK_KEYS else list(_BLOCK_KEYS)
    assert rep["findings"][0]["disabled_settings"] == expected
    assert rep["score"] == 100 - penalty


@pytest.mark.parametrize("strategy", ["REPLICA", "DAEMON"])
def test_moto_aws_ecspublicip_finding_only(aws, strategy):
    resources = _setup(aws, public_ip="ENABLED", strategy=strategy)
    rep = _audit(aws)
    assert _found(rep) == [("aws_ecs_service_public_ip_enabled", "medium", resources["service_arn"])]
    assert rep["score"] == 100 - 8


def test_moto_aws_rdsclustersnap_finding_only(aws):
    _setup(aws, restore="all")
    rep = _audit(aws)
    assert _found(rep) == [("aws_rds_cluster_snapshot_public", "high", "svc-ops-snap")]
    assert rep["score"] == 100 - 18


def test_moto_aws_s3accountblock_ecspublicip_rdsclustersnap_all_findings(aws):
    _setup(aws, s3="missing", public_ip="ENABLED", restore="all")
    rep = _audit(aws)
    assert {f["type"] for f in rep["findings"]} == {
        "aws_s3_account_public_access_block_incomplete",
        "aws_ecs_service_public_ip_enabled",
        "aws_rds_cluster_snapshot_public",
    }
    assert rep["score"] == 100 - 18 - 8 - 18


def test_moto_aws_ecs_batches_and_pagination(aws, monkeypatch):
    resources = _setup(aws, public_ip="ENABLED")
    for i in range(11):
        resources["create_ecs"](name=f"svc-ops-{i}")
    aws["ecs"].create_cluster(clusterName="svc-ops-second")
    ecs = aws["ecs"]
    list_clusters, list_services, describe_services = ecs.list_clusters, ecs.list_services, ecs.describe_services
    batch_sizes = []

    def paged(method, field):
        def call(**kw):
            # Request the full page, then return a single item per simulated page.
            offset = int(kw.pop("nextToken", "0"))
            result = method(**kw)
            items = result.get(field) or []
            out = {field: items[offset:offset + 1]}
            if offset + 1 < len(items):
                out["nextToken"] = str(offset + 1)
            return out
        return call

    def describe(**kw):
        batch_sizes.append(len(kw["services"]))
        return describe_services(**kw)

    monkeypatch.setattr(ecs, "list_clusters", paged(list_clusters, "clusterArns"))
    monkeypatch.setattr(ecs, "list_services", paged(list_services, "serviceArns"))
    monkeypatch.setattr(ecs, "describe_services", describe)
    rep = _audit(aws)
    assert rep["services_checked"] == 12
    assert len(rep["findings"]) == 12

    monkeypatch.setattr(ecs, "list_services", list_services)
    batch_sizes.clear()
    rep = _audit(aws)
    assert rep["services_checked"] == 12
    assert sorted(batch_sizes) == [2, 10]


def test_moto_aws_rds_snapshot_pagination(aws, monkeypatch):
    _setup(aws)
    rds = aws["rds"]
    rds.create_db_cluster_snapshot(DBClusterSnapshotIdentifier="svc-ops-snap-second", DBClusterIdentifier="svc-ops")
    rds.modify_db_cluster_snapshot_attribute(
        DBClusterSnapshotIdentifier="svc-ops-snap-second", AttributeName="restore", ValuesToAdd=["all"],
    )
    original = rds.describe_db_cluster_snapshots

    def paged(**kw):
        offset = int(kw.pop("Marker", "0"))
        items = original(**kw).get("DBClusterSnapshots") or []
        out = {"DBClusterSnapshots": items[offset:offset + 1]}
        if offset + 1 < len(items):
            out["Marker"] = str(offset + 1)
        return out

    monkeypatch.setattr(rds, "describe_db_cluster_snapshots", paged)
    rep = _audit(aws)
    assert rep["cluster_snapshots_checked"] == 2
    assert _found(rep) == [("aws_rds_cluster_snapshot_public", "high", "svc-ops-snap-second")]


@pytest.mark.parametrize("client,method", [
    ("s3control", "get_public_access_block"),
    ("ecs", "describe_services"),
    ("rds", "describe_db_cluster_snapshot_attributes"),
])
def test_moto_aws_access_denied_is_not_reported_clean(aws, monkeypatch, client, method):
    _setup(aws)
    from botocore.exceptions import ClientError

    def denied(**kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, method)

    monkeypatch.setattr(aws[client], method, denied)
    with pytest.raises(ClientError):
        _audit(aws)

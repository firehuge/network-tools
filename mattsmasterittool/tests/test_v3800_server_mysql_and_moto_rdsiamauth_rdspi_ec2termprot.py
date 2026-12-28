import pytest

from app.p4.patching import (
    audit_aws_rdsiamauth_rdspi_ec2termprot_posture,
    audit_mysql_server_fleet_lifecycle,
    fetch_mysql_release_lifecycle,
)

_MYSQL_CYCLES = [
    {"cycle": "9.7", "eol": "2034-04-30", "latest": "9.7.4", "lts": True},
    {"cycle": "26.10", "eol": False, "latest": "26.10.0", "lts": False},
    {"cycle": "8.4", "eol": "2032-04-30", "latest": "8.4.13", "lts": True},
    {"cycle": "8.0", "eol": "2026-04-30", "latest": "8.0.46", "lts": "2023-07-18"},
    {"cycle": "5.7", "eol": "2023-10-31", "latest": "5.7.44", "lts": False},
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


def test_mysql_release_lifecycle_mocked_httpx(monkeypatch):
    import httpx

    calls = []

    def fake_get(url, timeout=None, follow_redirects=None):
        calls.append((url, timeout, follow_redirects))
        return _FakeResp(_MYSQL_CYCLES, content=b"[{}]")

    monkeypatch.setattr(httpx, "get", fake_get)
    res = fetch_mysql_release_lifecycle()
    assert res["schema"] == "mmit.server.mysql_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/mysql.json"
    assert calls == [("https://endoflife.date/api/mysql.json", 10.0, False)]
    assert res["cycle_count"] == 5
    assert res["by_cycle"]["9.7"]["lts"] is True
    assert res["by_cycle"]["26.10"]["eol"] == ""
    assert res["by_cycle"]["26.10"]["eol_flag"] is False
    assert res["by_cycle"]["8.0"]["lts"] is True


def test_mysql_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    import httpx

    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: _FakeResp([], content=b"x" * 512_001))
    with pytest.raises(ValueError, match="mysql_lifecycle_response_too_large"):
        fetch_mysql_release_lifecycle()

    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: _FakeResp({"oops": 1}))
    with pytest.raises(ValueError, match="mysql_lifecycle_unexpected_payload"):
        fetch_mysql_release_lifecycle()


def _cycles_from_fixture():
    by_cycle = {}
    for item in _MYSQL_CYCLES:
        eol_val = item["eol"]
        lts_val = item["lts"]
        by_cycle[item["cycle"]] = {
            "cycle": item["cycle"],
            "eol": "" if isinstance(eol_val, bool) else str(eol_val),
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": item["latest"],
            "lts": bool(lts_val),
        }
    return by_cycle


def test_mysql_fleet_lifecycle_scoring():
    rep = audit_mysql_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "8.4.13"},
            {"host": "198.51.100.61", "installed_version": "8.4.2"},
            {"host": "203.0.113.62", "installed_version": "26.10.0"},
            {"host": "192.0.2.63", "installed_version": "8.0.46"},
            {"host": "192.0.2.64", "installed_version": "5.7.44"},
            {"host": "192.0.2.65", "installed_version": "5.5.62"},
        ],
        by_cycle=_cycles_from_fixture(),
        as_of_date="2026-12-28",
    )
    assert rep["hosts_audited"] == 6
    types = {f["type"] for f in rep["findings"]}
    assert types == {"mysql_patch_drift", "mysql_non_lts_branch", "mysql_eol_branch", "mysql_eol_or_unknown_cycle"}
    sev = {f["type"]: f["severity"] for f in rep["findings"]}
    assert sev["mysql_patch_drift"] == "high"
    assert sev["mysql_non_lts_branch"] == "low"
    assert sev["mysql_eol_branch"] == "critical"
    # 3 critical (8.0, 5.7, 5.5), 1 high drift (8.4.2), 1 low non-LTS (26.10)
    assert rep["score"] == 0  # 100 - 90 - 18 - 3 floored at 0


def test_mysql_fleet_lifecycle_clean_and_floor():
    clean = audit_mysql_server_fleet_lifecycle(
        [{"host": "192.0.2.70", "installed_version": "9.7.4"}],
        by_cycle=_cycles_from_fixture(),
    )
    assert clean["findings"] == []
    assert clean["score"] == 100
    assert clean["grade"] == "A"

    hosts = [{"host": f"192.0.2.{80 + i}", "installed_version": "5.7.44"} for i in range(5)]
    floored = audit_mysql_server_fleet_lifecycle(hosts, by_cycle=_cycles_from_fixture())
    assert floored["score"] == 0
    assert floored["grade"] == "F"


def _db(rds, ident, **kw):
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="mysql",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="svcops",
        MasterUserPassword="example-pass-1",
        **kw,
    )


def test_moto_aws_rdsiamauth_rdspi_ec2termprot_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        _db(rds, "svc-db-plain")
        img = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1)

        rep = audit_aws_rdsiamauth_rdspi_ec2termprot_posture(rds_client=rds, ec2_client=ec2)
        assert rep["schema"] == "mmit.server.aws_rdsiamauth_rdspi_ec2termprot_posture.v1"
        assert rep["db_instances_checked"] == 1
        assert rep["instances_checked"] == 1
        types = {f["type"] for f in rep["findings"]}
        assert types == {
            "aws_rds_iam_db_auth_disabled",
            "aws_rds_performance_insights_disabled",
            "aws_ec2_termination_protection_disabled",
        }
        assert rep["score"] == 100 - 16 - 3


def test_moto_aws_rdsiamauth_finding_only():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        _db(rds, "svc-db-nopi", EnablePerformanceInsights=True)
        img = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        iid = ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
        ec2.modify_instance_attribute(InstanceId=iid, DisableApiTermination={"Value": True})

        rep = audit_aws_rdsiamauth_rdspi_ec2termprot_posture(rds_client=rds, ec2_client=ec2)
        assert [f["type"] for f in rep["findings"]] == ["aws_rds_iam_db_auth_disabled"]


def test_moto_aws_rdspi_finding_only():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        _db(rds, "svc-db-noiam", EnableIAMDatabaseAuthentication=True)

        rep = audit_aws_rdsiamauth_rdspi_ec2termprot_posture(rds_client=rds, ec2_client=ec2)
        assert [f["type"] for f in rep["findings"]] == ["aws_rds_performance_insights_disabled"]
        assert rep["instances_checked"] == 0


def test_moto_aws_ec2termprot_finding_only():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        _db(rds, "svc-db-ok", EnableIAMDatabaseAuthentication=True, EnablePerformanceInsights=True)
        img = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1)

        rep = audit_aws_rdsiamauth_rdspi_ec2termprot_posture(rds_client=rds, ec2_client=ec2)
        assert [f["type"] for f in rep["findings"]] == ["aws_ec2_termination_protection_disabled"]


def test_moto_aws_rdsiamauth_rdspi_ec2termprot_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        _db(rds, "svc-db-hardened", EnableIAMDatabaseAuthentication=True, EnablePerformanceInsights=True)
        img = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        iid = ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1)["Instances"][0]["InstanceId"]
        ec2.modify_instance_attribute(InstanceId=iid, DisableApiTermination={"Value": True})

        rep = audit_aws_rdsiamauth_rdspi_ec2termprot_posture(rds_client=rds, ec2_client=ec2)
        assert rep["findings"] == []
        assert rep["score"] == 100
        assert rep["grade"] == "A"

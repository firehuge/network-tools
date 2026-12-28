import pytest

from app.p4.sbom import (
    audit_aws_rdslogexport_ec2ebsopt_ec2apistop_posture,
    audit_rabbitmq_server_fleet_lifecycle,
    fetch_rabbitmq_release_lifecycle,
)

# Realistic fixture: every published RabbitMQ branch is non-LTS.
_RABBITMQ_CYCLES = [
    {"cycle": "4.4", "eol": "2027-07-31", "latest": "4.4.2", "lts": False},
    {"cycle": "4.3", "eol": "2027-01-31", "latest": "4.3.9", "lts": False},
    {"cycle": "4.2", "eol": "2026-07-31", "latest": "4.2.9", "lts": False},
    {"cycle": "3.13", "eol": "2024-09-30", "latest": "3.13.7", "lts": False},
    {"cycle": "3.9", "eol": True, "latest": "3.9.29", "lts": False},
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


def test_rabbitmq_release_lifecycle_mocked_httpx(monkeypatch):
    import httpx

    calls = []

    def fake_get(url, timeout=None, follow_redirects=None):
        calls.append((url, timeout, follow_redirects))
        return _FakeResp(_RABBITMQ_CYCLES, content=b"[{}]")

    monkeypatch.setattr(httpx, "get", fake_get)
    res = fetch_rabbitmq_release_lifecycle()
    assert res["schema"] == "mmit.server.rabbitmq_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/rabbitmq.json"
    assert calls == [("https://endoflife.date/api/rabbitmq.json", 10.0, False)]
    assert res["cycle_count"] == 5
    assert res["by_cycle"]["4.4"]["lts"] is False
    assert res["by_cycle"]["3.9"]["eol"] == ""
    assert res["by_cycle"]["3.9"]["eol_flag"] is True


def test_rabbitmq_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    import httpx

    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: _FakeResp([], content=b"x" * 512_001))
    with pytest.raises(ValueError, match="rabbitmq_lifecycle_response_too_large"):
        fetch_rabbitmq_release_lifecycle()

    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: _FakeResp({"oops": 1}))
    with pytest.raises(ValueError, match="rabbitmq_lifecycle_unexpected_payload"):
        fetch_rabbitmq_release_lifecycle()


def _cycles_from_fixture(items=None):
    by_cycle = {}
    for item in (_RABBITMQ_CYCLES if items is None else items):
        eol_val = item["eol"]
        by_cycle[item["cycle"]] = {
            "cycle": item["cycle"],
            "eol": "" if isinstance(eol_val, bool) else str(eol_val),
            "eol_flag": bool(eol_val) if isinstance(eol_val, bool) else False,
            "latest": item["latest"],
            "lts": bool(item["lts"]),
        }
    return by_cycle


def test_rabbitmq_fleet_lifecycle_scoring():
    rep = audit_rabbitmq_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "4.4.2"},
            {"host": "198.51.100.61", "installed_version": "4.4.0"},
            {"host": "203.0.113.62", "installed_version": "4.3.9"},
            {"host": "192.0.2.63", "installed_version": "4.2.9"},
            {"host": "192.0.2.64", "installed_version": "3.9.29"},
            {"host": "192.0.2.65", "installed_version": "3.6.16"},
        ],
        by_cycle=_cycles_from_fixture(),
        as_of_date="2026-12-28",
    )
    assert rep["hosts_audited"] == 6
    types = {f["type"] for f in rep["findings"]}
    # Feed has no LTS branches, so 4.3.9 is not flagged as non-LTS.
    assert types == {"rabbitmq_patch_drift", "rabbitmq_eol_branch", "rabbitmq_eol_or_unknown_cycle"}
    sev = {f["type"]: f["severity"] for f in rep["findings"]}
    assert sev["rabbitmq_patch_drift"] == "high"
    assert sev["rabbitmq_eol_branch"] == "critical"
    # 3 critical (4.2, 3.9, 3.6), 1 high drift (4.4.0)
    assert rep["score"] == 0  # 100 - 90 - 18 floored at 0


def test_rabbitmq_fleet_lifecycle_clean_and_partial():
    clean = audit_rabbitmq_server_fleet_lifecycle(
        [{"host": "192.0.2.70", "installed_version": "4.4.2"}],
        by_cycle=_cycles_from_fixture(),
    )
    assert clean["findings"] == []
    assert clean["score"] == 100
    assert clean["grade"] == "A"

    partial = audit_rabbitmq_server_fleet_lifecycle(
        [
            {"host": "198.51.100.71", "installed_version": "4.4.1"},
            {"host": "203.0.113.72", "installed_version": "4.3.9"},
        ],
        by_cycle=_cycles_from_fixture(),
    )
    assert [f["type"] for f in partial["findings"]] == ["rabbitmq_patch_drift"]
    assert partial["score"] == 100 - 18


def test_rabbitmq_non_lts_flagged_when_feed_has_lts_branch():
    with_lts = [dict(item, lts=(item["cycle"] == "4.4")) for item in _RABBITMQ_CYCLES]
    rep = audit_rabbitmq_server_fleet_lifecycle(
        [
            {"host": "192.0.2.73", "installed_version": "4.4.2"},
            {"host": "198.51.100.74", "installed_version": "4.3.9"},
        ],
        by_cycle=_cycles_from_fixture(with_lts),
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"], f["cycle"]) for f in rep["findings"]] == [
        ("rabbitmq_non_lts_branch", "low", "4.3"),
    ]
    assert rep["score"] == 100 - 3


def _db(rds, ident, **kw):
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="svcops",
        MasterUserPassword="example-pass-1",
        **kw,
    )


def _instance(ec2, *, ebs_optimized=False, stop_protection=False):
    img = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    kw = {"EbsOptimized": True} if ebs_optimized else {}
    iid = ec2.run_instances(ImageId=img, MinCount=1, MaxCount=1, InstanceType="t3.micro", **kw)["Instances"][0]["InstanceId"]
    if stop_protection:
        ec2.modify_instance_attribute(InstanceId=iid, DisableApiStop={"Value": True})
    return iid


def _clients(boto3):
    return boto3.client("rds", region_name="us-east-1"), boto3.client("ec2", region_name="us-east-1")


def test_moto_aws_rdslogexport_finding_only():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds, ec2 = _clients(boto3)
        _db(rds, "svc-db-nologs")
        _instance(ec2, ebs_optimized=True, stop_protection=True)

        rep = audit_aws_rdslogexport_ec2ebsopt_ec2apistop_posture(rds_client=rds, ec2_client=ec2)
        assert rep["schema"] == "mmit.server.aws_rdslogexport_ec2ebsopt_ec2apistop_posture.v1"
        assert [f["type"] for f in rep["findings"]] == ["aws_rds_cloudwatch_log_exports_disabled"]
        assert rep["findings"][0]["resource_id"] == "svc-db-nologs"
        assert rep["score"] == 100 - 8


def test_moto_aws_ec2ebsopt_finding_only():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds, ec2 = _clients(boto3)
        _db(rds, "svc-db-logs", EnableCloudwatchLogsExports=["postgresql", "upgrade"])
        _instance(ec2, ebs_optimized=False, stop_protection=True)

        rep = audit_aws_rdslogexport_ec2ebsopt_ec2apistop_posture(rds_client=rds, ec2_client=ec2)
        assert [f["type"] for f in rep["findings"]] == ["aws_ec2_ebs_optimization_disabled"]
        assert rep["score"] == 100 - 3


def test_moto_aws_ec2apistop_finding_only():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds, ec2 = _clients(boto3)
        _db(rds, "svc-db-logs", EnableCloudwatchLogsExports=["postgresql"])
        _instance(ec2, ebs_optimized=True, stop_protection=False)

        rep = audit_aws_rdslogexport_ec2ebsopt_ec2apistop_posture(rds_client=rds, ec2_client=ec2)
        assert [f["type"] for f in rep["findings"]] == ["aws_ec2_stop_protection_disabled"]
        assert rep["score"] == 100 - 8


def test_moto_aws_rdslogexport_ec2ebsopt_ec2apistop_all_findings():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds, ec2 = _clients(boto3)
        _db(rds, "svc-db-plain")
        _instance(ec2)

        rep = audit_aws_rdslogexport_ec2ebsopt_ec2apistop_posture(rds_client=rds, ec2_client=ec2)
        assert (rep["db_instances_checked"], rep["instances_checked"]) == (1, 1)
        types = {f["type"] for f in rep["findings"]}
        assert types == {
            "aws_rds_cloudwatch_log_exports_disabled",
            "aws_ec2_ebs_optimization_disabled",
            "aws_ec2_stop_protection_disabled",
        }
        assert rep["score"] == 100 - 8 - 3 - 8


def test_moto_aws_rdslogexport_ec2ebsopt_ec2apistop_clean():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds, ec2 = _clients(boto3)
        _db(rds, "svc-db-hardened", EnableCloudwatchLogsExports=["postgresql", "upgrade"])
        _instance(ec2, ebs_optimized=True, stop_protection=True)

        rep = audit_aws_rdslogexport_ec2ebsopt_ec2apistop_posture(rds_client=rds, ec2_client=ec2)
        assert rep["findings"] == []
        assert rep["score"] == 100
        assert rep["grade"] == "A"

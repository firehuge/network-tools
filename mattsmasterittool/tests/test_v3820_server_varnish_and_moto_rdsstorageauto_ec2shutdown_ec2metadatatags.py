import json

import pytest

from app.p4.patching import (
    audit_aws_rdsstorageauto_ec2shutdown_ec2metadatatags_posture,
    audit_varnish_server_fleet_lifecycle,
    fetch_varnish_release_lifecycle,
)

_VARNISH_CYCLES = [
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
        return _FakeResp(_VARNISH_CYCLES if payload is None else payload)

    monkeypatch.setattr(httpx, "get", fake_get)
    return calls


def test_varnish_release_lifecycle_mocked_httpx(monkeypatch):
    calls = _mock_feed(monkeypatch)
    res = fetch_varnish_release_lifecycle()
    assert res["schema"] == "mmit.server.varnish_release_lifecycle.v1"
    assert res["source_url"] == "https://endoflife.date/api/varnish.json"
    assert calls == [("https://endoflife.date/api/varnish.json", 10.0, False)]
    assert res["cycle_count"] == 4
    assert res["by_cycle"]["9.1"]["lts"] is True
    assert res["by_cycle"]["7.0"]["eol"] == ""
    assert res["by_cycle"]["7.0"]["eol_flag"] is True


def test_varnish_release_lifecycle_rejects_large_or_bad_payload(monkeypatch):
    import httpx

    monkeypatch.setattr(httpx, "get", lambda url, timeout=None, follow_redirects=None: _FakeResp([], content=b"x" * 512_001))
    with pytest.raises(ValueError, match="varnish_lifecycle_response_too_large"):
        fetch_varnish_release_lifecycle()

    _mock_feed(monkeypatch, {"oops": 1})
    with pytest.raises(ValueError, match="varnish_lifecycle_unexpected_payload"):
        fetch_varnish_release_lifecycle()


def test_varnish_fleet_lifecycle_clean(monkeypatch):
    calls = _mock_feed(monkeypatch)
    rep = audit_varnish_server_fleet_lifecycle(
        [{"host": "192.0.2.70", "installed_version": "9.1.2"}],
        as_of_date="2026-12-28",
    )
    assert len(calls) == 1
    assert rep["hosts_audited"] == 1
    assert rep["findings"] == []
    assert rep["score"] == 100
    assert rep["grade"] == "A"


def test_varnish_fleet_lifecycle_findings(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_varnish_server_fleet_lifecycle(
        [
            {"host": "192.0.2.60", "installed_version": "9.1.2"},
            {"host": "198.51.100.61", "installed_version": "9.1.0"},
            {"host": "203.0.113.62", "installed_version": "9.0.4"},
            {"host": "192.0.2.63", "installed_version": "8.0.2"},
        ],
        as_of_date="2026-12-28",
    )
    assert [(f["type"], f["severity"]) for f in rep["findings"]] == [
        ("varnish_patch_drift", "high"),
        ("varnish_non_lts_branch", "low"),
        ("varnish_eol_branch", "critical"),
    ]
    assert rep["score"] == 100 - 18 - 3 - 30


def test_varnish_fleet_lifecycle_floor_and_unknown(monkeypatch):
    _mock_feed(monkeypatch)
    rep = audit_varnish_server_fleet_lifecycle(
        [
            {"host": "192.0.2.64", "installed_version": "7.0.3"},
            {"host": "192.0.2.65", "installed_version": "6.0.1"},
            {"host": "198.51.100.66", "installed_version": "8.0.2"},
            {"host": "203.0.113.67", "installed_version": "unknown"},
        ],
        as_of_date="2026-12-28",
    )
    assert [f["type"] for f in rep["findings"]] == [
        "varnish_eol_branch",
        "varnish_eol_or_unknown_cycle",
        "varnish_eol_branch",
        "varnish_eol_or_unknown_cycle",
    ]
    assert rep["score"] == 0
    assert rep["grade"] == "F"


def test_varnish_non_lts_skipped_when_feed_has_no_lts_branch(monkeypatch):
    _mock_feed(monkeypatch, [dict(item, lts=False) for item in _VARNISH_CYCLES])
    rep = audit_varnish_server_fleet_lifecycle(
        [{"host": "198.51.100.74", "installed_version": "9.0.4"}],
        as_of_date="2026-12-28",
    )
    assert rep["findings"] == []
    assert rep["score"] == 100


def _db(rds, ident, **kw):
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        Engine="postgres",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="svcops",
        **kw,
    )


def _instance(ec2, *, shutdown="stop", metadata_tags="disabled"):
    img = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
    return ec2.run_instances(
        ImageId=img,
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro",
        InstanceInitiatedShutdownBehavior=shutdown,
        MetadataOptions={"InstanceMetadataTags": metadata_tags},
    )["Instances"][0]["InstanceId"]


@pytest.mark.parametrize(
    "storage_auto,shutdown,metadata_tags,expected",
    [
        (True, "stop", "disabled", []),
        (False, "stop", "disabled", [("aws_rds_storage_autoscaling_disabled", "medium")]),
        (True, "terminate", "disabled", [("aws_ec2_shutdown_terminates_instance", "medium")]),
        (True, "stop", "enabled", [("aws_ec2_instance_metadata_tags_enabled", "low")]),
        (
            False,
            "terminate",
            "enabled",
            [
                ("aws_rds_storage_autoscaling_disabled", "medium"),
                ("aws_ec2_shutdown_terminates_instance", "medium"),
                ("aws_ec2_instance_metadata_tags_enabled", "low"),
            ],
        ),
    ],
    ids=["clean", "rds-storage-autoscaling", "ec2-shutdown", "ec2-metadata-tags", "all-findings"],
)
def test_moto_aws_rdsstorageauto_ec2shutdown_ec2metadatatags(storage_auto, shutdown, metadata_tags, expected):
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        _db(rds, "svc-db-main", **({"MaxAllocatedStorage": 100} if storage_auto else {}))
        iid = _instance(ec2, shutdown=shutdown, metadata_tags=metadata_tags)

        rep = audit_aws_rdsstorageauto_ec2shutdown_ec2metadatatags_posture(rds_client=rds, ec2_client=ec2)
        assert rep["schema"] == "mmit.server.aws_rdsstorageauto_ec2shutdown_ec2metadatatags_posture.v1"
        assert (rep["db_instances_checked"], rep["instances_checked"]) == (1, 1)
        assert [(f["type"], f["severity"]) for f in rep["findings"]] == expected
        for f in rep["findings"]:
            assert f["resource_id"] == ("svc-db-main" if f["type"].startswith("aws_rds_") else iid)
        weights = {"critical": 30, "high": 18, "medium": 8, "low": 3}
        assert rep["score"] == 100 - sum(weights[sev] for _, sev in expected)
        if not expected:
            assert rep["grade"] == "A"


def test_moto_aws_skips_terminated_instances():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        rds = boto3.client("rds", region_name="us-east-1")
        ec2 = boto3.client("ec2", region_name="us-east-1")
        iid = _instance(ec2, shutdown="terminate", metadata_tags="enabled")
        ec2.terminate_instances(InstanceIds=[iid])

        rep = audit_aws_rdsstorageauto_ec2shutdown_ec2metadatatags_posture(rds_client=rds, ec2_client=ec2)
        assert rep["instances_checked"] == 0
        assert rep["findings"] == []
        assert rep["score"] == 100

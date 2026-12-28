"""v3440: Live zero-key Microsoft PowerShell Gallery v2 auditor + Moto AWS Config/EventBridge/CloudWatch gate."""

import pytest

from app.p4.patching import (
    audit_aws_config_events_cloudwatch_server_posture,
    audit_server_psgallery_modules_drift,
    fetch_psgallery_module_metadata,
)


def test_psgallery_validation_rejects_bad_names():
    with pytest.raises(ValueError):
        fetch_psgallery_module_metadata("../etc/passwd")
    with pytest.raises(ValueError):
        fetch_psgallery_module_metadata("PSWindowsUpdate' or 1=1")


def test_psgallery_live_zero_key_fetch_pswindowsupdate():
    meta = fetch_psgallery_module_metadata("PSWindowsUpdate")
    assert meta["schema"] == "mmit.server.psgallery_metadata.v1"
    assert meta["module"] == "PSWindowsUpdate"
    assert meta["latest_version"]
    assert meta["versions_sampled"] >= 1


def test_psgallery_drift_scoring():
    upstream = {
        "pswindowsupdate": {"latest_version": "2.2.1.5"},
        "dbatools": {"latest_version": "2.1.30"},
    }
    res = audit_server_psgallery_modules_drift(
        [
            {"host": "192.0.2.70", "module": "PSWindowsUpdate", "version": "2.2.1.5"},
            {"host": "192.0.2.71", "module": "PSWindowsUpdate", "version": "1.6.1.1"},
            {"host": "192.0.2.72", "module": "dbatools", "version": "2.1.30-preview1"},
            {"host": "192.0.2.73", "module": "UnknownMod", "version": "1.0.0"},
        ],
        upstream,
    )
    assert res["schema"] == "mmit.server.psgallery_drift.v1"
    assert res["modules_audited"] == 4
    types = {f["type"] for f in res["findings"]}
    assert {
        "major_psgallery_module_drift",
        "psgallery_prerelease_installed",
        "psgallery_metadata_missing",
    }.issubset(types)


def test_moto_aws_config_events_cloudwatch_live_sim():
    moto = pytest.importorskip("moto")
    boto3 = pytest.importorskip("boto3")
    with moto.mock_aws():
        cfg = boto3.client("config", region_name="us-east-1")
        ev = boto3.client("events", region_name="us-east-1")
        cw = boto3.client("cloudwatch", region_name="us-east-1")

        cfg.put_configuration_recorder(
            ConfigurationRecorder={"name": "default", "roleARN": "arn:aws:iam::123456789012:role/sim-config"}
        )

        ev.put_rule(Name="srv-rule-disabled", ScheduleExpression="rate(1 hour)", State="DISABLED")
        ev.put_rule(Name="srv-rule-enabled", ScheduleExpression="rate(1 hour)", State="ENABLED")

        cw.put_metric_alarm(
            AlarmName="srv-alarm-no-action",
            MetricName="CPUUtilization",
            Namespace="AWS/EC2",
            Statistic="Average",
            Period=300,
            EvaluationPeriods=1,
            Threshold=80.0,
            ComparisonOperator="GreaterThanThreshold",
        )
        cw.put_metric_alarm(
            AlarmName="srv-alarm-wired",
            MetricName="CPUUtilization",
            Namespace="AWS/EC2",
            Statistic="Average",
            Period=300,
            EvaluationPeriods=1,
            Threshold=90.0,
            ComparisonOperator="GreaterThanThreshold",
            AlarmActions=["arn:aws:sns:us-east-1:123456789012:srv-alerts"],
        )

        report = audit_aws_config_events_cloudwatch_server_posture(
            config_client=cfg,
            events_client=ev,
            cloudwatch_client=cw,
            region="us-east-1",
        )
        assert report["schema"] == "mmit.server.aws_config_events_cw_posture.v1"
        assert report["recorders_checked"] == 1
        assert report["rules_checked"] == 2
        assert report["alarms_checked"] == 2
        types = {f["type"] for f in report["findings"]}
        assert types == {
            "aws_config_recorder_stopped",
            "aws_eventbridge_rule_disabled",
            "aws_cloudwatch_alarm_no_actions",
        }
        assert report["score"] == 66
        assert report["grade"] == "D"

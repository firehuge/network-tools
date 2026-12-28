"""Moto sandbox AWS CloudWatch CIS Benchmark 4.x network/firewall/IAM alarm coverage auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("region", "AWS region audited", "text"),
    ("verification_tier", "Verification tier", "text"),
    ("total_alarms", "Total CloudWatch metric alarms", "int"),
    ("actions_disabled_count", "Alarms with ActionsEnabled=False", "int"),
    ("missing_action_target_count", "Alarms missing SNS/action targets", "int"),
    ("cis_network_alarm_count", "Active alarms matching CIS network/IAM keywords", "int"),
    ("risk_level", "Overall risk rating", "enum"),
    ("findings", "Audit findings", "list"),
]

_CIS_KEYWORDS = ("securitygroup", "sg", "nacl", "networkacl", "route", "vpc", "iam", "root", "cloudtrail", "kms", "firewall")


def audit_aws_cloudwatch_cis_alarms(
    region: str = "us-east-1",
    client: Any = None,
) -> dict[str, Any]:
    if client is None:
        import boto3
        client = boto3.client("cloudwatch", region_name=region)
    alarms = client.describe_alarms().get("MetricAlarms") or []
    actions_disabled = 0
    missing_targets = 0
    cis_matched = 0
    findings: list[str] = []
    for al in alarms:
        aname = str(al.get("AlarmName", ""))
        mname = str(al.get("MetricName", ""))
        enabled = bool(al.get("ActionsEnabled", True))
        targets = al.get("AlarmActions") or []
        if not enabled:
            actions_disabled += 1
            findings.append(f"Alarm {aname} has ActionsEnabled=False")
        if not targets:
            missing_targets += 1
            findings.append(f"Alarm {aname} has no AlarmActions notification target")
        hay = (aname + " " + mname).lower()
        if enabled and any(k in hay for k in _CIS_KEYWORDS):
            cis_matched += 1
    if len(alarms) == 0 or cis_matched == 0:
        findings.append("No active CIS network/firewall/IAM security metric alarms detected (CIS AWS 4.x)")
        risk = "high"
    elif actions_disabled > 0 or missing_targets > 0:
        risk = "medium"
    else:
        risk = "low"
    row = {
        "region": region,
        "verification_tier": "sandbox",
        "total_alarms": len(alarms),
        "actions_disabled_count": actions_disabled,
        "missing_action_target_count": missing_targets,
        "cis_network_alarm_count": cis_matched,
        "risk_level": risk,
        "findings": findings,
    }
    return {
        "module": "fw_enterprise_aws_cloudwatch_cis_alarms_sim",
        "verification_tier": "sandbox",
        "high_risk_count": 1 if risk == "high" else 0,
        "rows": [row],
    }


@router.post("/api/v1/network/aws-cloudwatch-cis-alarms-sim/audit")
async def api_audit_aws_cloudwatch_cis_alarms(request: Request) -> dict[str, Any]:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    region = str(payload.get("region", "us-east-1")) if isinstance(payload, dict) else "us-east-1"
    return audit_aws_cloudwatch_cis_alarms(region=region)


def register(app, T=None):
    app.include_router(router)

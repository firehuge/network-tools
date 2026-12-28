"""AWS CloudWatch Metric Alarm ActionsEnabled & Blind-Spot Auditor (sandbox Moto).

Audits CloudWatch metric alarms via cloudwatch.describe_alarms for silent alarms
(ActionsEnabled=False), empty AlarmActions lists (no SNS/Ops destination), and
missing-data blind spots.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("alarm_name", "CloudWatch Metric Alarm name", "text"),
    ("namespace", "CloudWatch metric namespace", "text"),
    ("metric_name", "CloudWatch metric name", "text"),
    ("actions_enabled", "Whether alarm actions are enabled", "bool"),
    ("alarm_action_count", "Number of configured AlarmActions destinations", "int"),
    ("treat_missing_data", "TreatMissingData policy", "text"),
    ("risk_level", "Overall CloudWatch alarm alerting risk level", "enum"),
    ("findings", "List of CloudWatch alarm blind-spot findings", "list"),
]


def evaluate_cw_alarm_actions(alarms: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for a in alarms:
        name = str(a.get("AlarmName") or "")
        ns = str(a.get("Namespace") or "")
        metric = str(a.get("MetricName") or "")
        enabled = bool(a.get("ActionsEnabled", True))
        actions = list(a.get("AlarmActions") or [])
        tmd = str(a.get("TreatMissingData") or "missing")
        findings: list[str] = []

        if not enabled:
            findings.append(f"CloudWatch alarm '{name}' has ActionsEnabled=False (silent alert blind spot)")
        if len(actions) == 0:
            findings.append(f"CloudWatch alarm '{name}' has zero AlarmActions (no SNS/incident notification target)")
        if tmd.lower() == "ignore":
            findings.append(f"CloudWatch alarm '{name}' sets TreatMissingData='ignore' (masks telemetry outages)")

        if not enabled or len(actions) == 0:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "alarm_name": name,
                "namespace": ns,
                "metric_name": metric,
                "actions_enabled": enabled,
                "alarm_action_count": len(actions),
                "treat_missing_data": tmd,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_cloudwatch_alarm_actions_sim",
        "mode": "sandbox",
        "alarm_count": len(rows),
        "silent_alarm_count": sum(1 for r in rows if not r["actions_enabled"] or r["alarm_action_count"] == 0),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_cw_alarm_actions(cw_client: Any) -> dict[str, Any]:
    alarms = list(cw_client.describe_alarms().get("MetricAlarms") or [])
    return evaluate_cw_alarm_actions(alarms)


@router.post("/api/v1/network/aws-cw-alarm-actions/audit")
async def api_aws_cw_alarm_actions_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    alarms = payload.get("alarms")
    if isinstance(alarms, list):
        return JSONResponse(evaluate_cw_alarm_actions(alarms))
    return JSONResponse(evaluate_cw_alarm_actions([]))


@router.get("/network/aws-cw-alarm-actions/export.md")
async def ui_aws_cw_alarm_actions_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS CloudWatch Alarm Actions & Blind-Spot Auditor (sandbox)\n\n"
        "Audits CloudWatch metric alarms for disabled actions, missing SNS targets, and missing-data blind spots.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""AWS EventBridge Scheduler KMS Encryption & Dead-Letter Queue Auditor (sandbox Moto).

Audits Amazon EventBridge Scheduler schedules via scheduler.list_schedules and
get_schedule for missing customer-managed KmsKeyArn and missing Target DeadLetterConfig.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("schedule_name", "EventBridge Scheduler schedule name", "text"),
    ("has_kms_key", "Whether a customer-managed KmsKeyArn is configured", "bool"),
    ("has_dlq", "Whether Target.DeadLetterConfig.Arn is configured", "bool"),
    ("risk_level", "Overall EventBridge schedule security/resilience risk level", "enum"),
    ("findings", "List of EventBridge Scheduler KMS and DLQ findings", "list"),
]


def evaluate_scheduler_schedules(schedules: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in schedules:
        name = str(item.get("Name") or item.get("schedule_name") or "")
        has_kms = bool(str(item.get("KmsKeyArn") or "").strip())
        target = item.get("Target") if isinstance(item.get("Target"), dict) else {}
        dlc = target.get("DeadLetterConfig") if isinstance(target.get("DeadLetterConfig"), dict) else {}
        has_dlq = bool(str(dlc.get("Arn") or "").strip())

        findings: list[str] = []
        if not has_kms:
            findings.append(f"Schedule '{name}' lacks customer-managed KmsKeyArn encryption")
        if not has_dlq:
            findings.append(f"Schedule '{name}' has no Target.DeadLetterConfig DLQ for failed invocations")

        if not has_kms and not has_dlq:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "schedule_name": name,
            "has_kms_key": has_kms,
            "has_dlq": has_dlq,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_scheduler_kms_dlq_sim",
        "mode": "sandbox",
        "schedule_count": len(rows),
        "missing_kms_count": sum(1 for r in rows if not r["has_kms_key"]),
        "missing_dlq_count": sum(1 for r in rows if not r["has_dlq"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_scheduler_schedules(scheduler_client: Any) -> dict[str, Any]:
    summaries = scheduler_client.list_schedules().get("Schedules", [])
    detailed = [
        scheduler_client.get_schedule(Name=s["Name"])
        for s in summaries
        if s.get("Name")
    ]
    return evaluate_scheduler_schedules(detailed)


@router.post("/api/v1/network/aws-scheduler-kms-dlq/audit")
async def api_aws_scheduler_kms_dlq_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    schedules = payload.get("schedules") if isinstance(payload, dict) and isinstance(payload.get("schedules"), list) else []
    return JSONResponse(evaluate_scheduler_schedules(schedules))


@router.get("/network/aws-scheduler-kms-dlq/report.md")
async def ui_aws_scheduler_kms_dlq_markdown() -> PlainTextResponse:
    sample = evaluate_scheduler_schedules([
        {"Name": "nightly-sync", "KmsKeyArn": "arn:aws:kms:us-east-1:123456789012:key/demo", "Target": {"DeadLetterConfig": {"Arn": "arn:aws:sqs:us-east-1:123456789012:dlq"}}}
    ])
    lines = ["# AWS EventBridge Scheduler KMS & DLQ Audit (sandbox)", "", "| Schedule | KMS Key | DLQ | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['schedule_name']} | {r['has_kms_key']} | {r['has_dlq']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

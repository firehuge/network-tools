"""AWS DataSync Task Verification Auditor (sandbox Moto).

Audits DataSync tasks via datasync.list_tasks and datasync.describe_task for
tasks whose VerifyMode is NONE, which skips integrity verification of
transferred data.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("task_arn", "DataSync task ARN", "text"),
    ("verify_mode", "DataSync task VerifyMode", "text"),
    ("verification_enabled", "Whether transferred data integrity is verified", "bool"),
    ("risk_level", "Overall DataSync verification risk level", "enum"),
    ("findings", "List of DataSync verification findings", "list"),
]


def evaluate_datasync_tasks(tasks: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for task in tasks:
        if not isinstance(task, dict):
            continue
        arn = str(task.get("TaskArn") or task.get("task_arn") or "")
        opts = task.get("Options") if isinstance(task.get("Options"), dict) else {}
        mode = str(opts.get("VerifyMode") or task.get("verify_mode") or "").upper()
        enabled = mode not in ("", "NONE")
        findings: list[str] = []
        if not enabled:
            findings.append(f"DataSync task '{arn}' does not verify transferred data (VerifyMode {mode or 'unset'})")
        rows.append({
            "task_arn": arn,
            "verify_mode": mode or "unset",
            "verification_enabled": enabled,
            "risk_level": "pass" if enabled else "medium",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_datasync_verify_sim",
        "mode": "sandbox",
        "task_count": len(rows),
        "unverified_count": sum(1 for r in rows if not r["verification_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_datasync_verify(datasync_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for task in datasync_client.list_tasks().get("Tasks", []):
        arn = task.get("TaskArn")
        detail = dict(task)
        if arn:
            got = datasync_client.describe_task(TaskArn=arn)
            detail.update({k: v for k, v in got.items() if k != "ResponseMetadata"})
        detailed.append(detail)
    return evaluate_datasync_tasks(detailed)


@router.post("/api/v1/network/aws-datasync-verify/audit")
async def api_aws_datasync_verify_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    tasks = payload.get("tasks") if isinstance(payload, dict) and isinstance(payload.get("tasks"), list) else []
    return JSONResponse(evaluate_datasync_tasks(tasks))


@router.get("/network/aws-datasync-verify/report.md")
async def ui_aws_datasync_verify_markdown() -> PlainTextResponse:
    sample = evaluate_datasync_tasks([{"TaskArn": "task-ok", "Options": {"VerifyMode": "POINT_IN_TIME_CONSISTENT"}}])
    lines = ["# AWS DataSync Verification Audit (sandbox)", "", "| Task | Verify Mode | Verified | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['task_arn']} | {r['verify_mode']} | {r['verification_enabled']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

"""AWS Managed Prometheus Workspace Logging Auditor (sandbox Moto).

Audits Amazon Managed Service for Prometheus workspaces via amp.list_workspaces
and amp.describe_logging_configuration for workspaces without a CloudWatch Logs
logging configuration.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("workspace_id", "Amazon Managed Prometheus workspace ID", "text"),
    ("alias", "Amazon Managed Prometheus workspace alias", "text"),
    ("logging_enabled", "Whether a CloudWatch Logs logging configuration exists", "bool"),
    ("log_group_arn", "CloudWatch Logs log group ARN receiving workspace logs", "text"),
    ("risk_level", "Overall Managed Prometheus logging risk level", "enum"),
    ("findings", "List of Managed Prometheus logging findings", "list"),
]


def evaluate_amp_workspaces(workspaces: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in workspaces:
        if not isinstance(item, dict):
            continue
        wid = str(item.get("workspaceId") or item.get("workspace_id") or "")
        alias = str(item.get("alias") or "")
        cfg = item.get("loggingConfiguration") if isinstance(item.get("loggingConfiguration"), dict) else {}
        log_arn = str(cfg.get("logGroupArn") or item.get("logGroupArn") or "")
        enabled = bool(log_arn)

        findings: list[str] = []
        if not enabled:
            findings.append(f"Managed Prometheus workspace '{alias or wid}' has no CloudWatch Logs logging configuration")

        rows.append({
            "workspace_id": wid,
            "alias": alias,
            "logging_enabled": enabled,
            "log_group_arn": log_arn,
            "risk_level": "pass" if enabled else "medium",
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_amp_logging_sim",
        "mode": "sandbox",
        "workspace_count": len(rows),
        "logging_disabled_count": sum(1 for r in rows if not r["logging_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_amp_workspaces(amp_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs = {"nextToken": token} if token else {}
        page = amp_client.list_workspaces(**kwargs)
        for ws in page.get("workspaces", []):
            wid = ws.get("workspaceId")
            cfg: dict[str, Any] = {}
            if wid:
                try:
                    cfg = amp_client.describe_logging_configuration(workspaceId=wid).get("loggingConfiguration", {}) or {}
                except Exception:
                    cfg = {}
            detailed.append({**ws, "loggingConfiguration": cfg})
        token = page.get("nextToken")
        if not token:
            break
    return evaluate_amp_workspaces(detailed)


@router.post("/api/v1/network/aws-amp-logging/audit")
async def api_aws_amp_logging_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    workspaces = payload.get("workspaces") if isinstance(payload, dict) and isinstance(payload.get("workspaces"), list) else []
    return JSONResponse(evaluate_amp_workspaces(workspaces))


@router.get("/network/aws-amp-logging/report.md")
async def ui_aws_amp_logging_markdown() -> PlainTextResponse:
    sample = evaluate_amp_workspaces([
        {"workspaceId": "ws-sample", "alias": "metrics-prod", "loggingConfiguration": {"logGroupArn": "arn:aws:logs:us-east-1:123456789012:log-group:/aws/amp/metrics"}}
    ])
    lines = ["# AWS Managed Prometheus Logging Audit (sandbox)", "", "| Workspace | Alias | Logging | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['workspace_id']} | {r['alias']} | {r['logging_enabled']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

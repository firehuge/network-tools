"""AWS EventBridge Pipes Logging Auditor (sandbox Moto).

Audits EventBridge Pipes via pipes.list_pipes and pipes.describe_pipe for
pipes with no log configuration or a logging level of OFF.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("pipe_name", "EventBridge pipe name", "text"),
    ("log_level", "EventBridge pipe logging level", "text"),
    ("logging_enabled", "Whether pipe execution logging is enabled", "bool"),
    ("risk_level", "Overall EventBridge Pipes logging risk level", "enum"),
    ("findings", "List of EventBridge Pipes logging findings", "list"),
]


def evaluate_pipes_logging(pipes: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for pipe in pipes:
        if not isinstance(pipe, dict):
            continue
        name = str(pipe.get("Name") or pipe.get("pipe_name") or "")
        log_cfg = pipe.get("LogConfiguration") if isinstance(pipe.get("LogConfiguration"), dict) else {}
        level = str(log_cfg.get("Level") or pipe.get("log_level") or "").upper()
        enabled = level not in ("", "OFF")
        findings: list[str] = []
        if not enabled:
            findings.append(f"EventBridge pipe '{name}' has logging {level or 'unset'}; enable pipe execution logging")
        rows.append({
            "pipe_name": name,
            "log_level": level or "unset",
            "logging_enabled": enabled,
            "risk_level": "pass" if enabled else "medium",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_pipes_logging_sim",
        "mode": "sandbox",
        "pipe_count": len(rows),
        "logging_disabled_count": sum(1 for r in rows if not r["logging_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_pipes_logging(pipes_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for pipe in pipes_client.list_pipes().get("Pipes", []):
        name = pipe.get("Name")
        detail = dict(pipe)
        if name:
            got = pipes_client.describe_pipe(Name=name)
            detail.update({k: v for k, v in got.items() if k != "ResponseMetadata"})
        detailed.append(detail)
    return evaluate_pipes_logging(detailed)


@router.post("/api/v1/network/aws-pipes-logging/audit")
async def api_aws_pipes_logging_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    pipes = payload.get("pipes") if isinstance(payload, dict) and isinstance(payload.get("pipes"), list) else []
    return JSONResponse(evaluate_pipes_logging(pipes))


@router.get("/network/aws-pipes-logging/report.md")
async def ui_aws_pipes_logging_markdown() -> PlainTextResponse:
    sample = evaluate_pipes_logging([{"Name": "pipe-info", "LogConfiguration": {"Level": "INFO"}}])
    lines = ["# AWS EventBridge Pipes Logging Audit (sandbox)", "", "| Pipe | Log Level | Logging Enabled | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['pipe_name']} | {r['log_level']} | {r['logging_enabled']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

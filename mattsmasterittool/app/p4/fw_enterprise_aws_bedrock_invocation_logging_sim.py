"""AWS Bedrock Model Invocation Logging Auditor (sandbox Moto).

Audits Amazon Bedrock model invocation logging via
bedrock.get_model_invocation_logging_configuration for accounts without
CloudWatch Logs or S3 delivery of model invocation logs.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("scope", "Bedrock invocation logging scope", "text"),
    ("cloudwatch_logging", "Whether invocation logs are delivered to CloudWatch Logs", "bool"),
    ("s3_logging", "Whether invocation logs are delivered to S3", "bool"),
    ("logging_enabled", "Whether any invocation log destination is configured", "bool"),
    ("risk_level", "Overall Bedrock invocation logging risk level", "enum"),
    ("findings", "List of Bedrock invocation logging findings", "list"),
]


def evaluate_bedrock_logging(config: dict[str, Any]) -> dict[str, Any]:
    cfg = config if isinstance(config, dict) else {}
    if isinstance(cfg.get("loggingConfig"), dict):
        cfg = cfg["loggingConfig"]
    cw = cfg.get("cloudWatchConfig") if isinstance(cfg.get("cloudWatchConfig"), dict) else {}
    s3 = cfg.get("s3Config") if isinstance(cfg.get("s3Config"), dict) else {}
    cw_on = bool(cw.get("logGroupName"))
    s3_on = bool(s3.get("bucketName"))
    enabled = cw_on or s3_on

    findings: list[str] = []
    if not enabled:
        findings.append("Bedrock model invocation logging is not configured to CloudWatch Logs or S3")

    row = {
        "scope": "model-invocation-logging",
        "cloudwatch_logging": cw_on,
        "s3_logging": s3_on,
        "logging_enabled": enabled,
        "risk_level": "pass" if enabled else "high",
        "findings": findings,
    }
    return {
        "auditor": "fw_enterprise_aws_bedrock_invocation_logging_sim",
        "mode": "sandbox",
        "scope_count": 1,
        "logging_disabled_count": 0 if enabled else 1,
        "high_risk_count": 0 if enabled else 1,
        "results": [row],
    }


def audit_aws_bedrock_logging(bedrock_client: Any) -> dict[str, Any]:
    try:
        cfg = bedrock_client.get_model_invocation_logging_configuration()
    except Exception:
        cfg = {}
    return evaluate_bedrock_logging(cfg)


@router.post("/api/v1/network/aws-bedrock-invocation-logging/audit")
async def api_aws_bedrock_invocation_logging_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    cfg = payload.get("logging") if isinstance(payload, dict) and isinstance(payload.get("logging"), dict) else {}
    return JSONResponse(evaluate_bedrock_logging(cfg))


@router.get("/network/aws-bedrock-invocation-logging/report.md")
async def ui_aws_bedrock_invocation_logging_markdown() -> PlainTextResponse:
    sample = evaluate_bedrock_logging({"loggingConfig": {"cloudWatchConfig": {"logGroupName": "/aws/bedrock/invocations"}}})
    lines = ["# AWS Bedrock Invocation Logging Audit (sandbox)", "", "| Scope | CloudWatch | S3 | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['scope']} | {r['cloudwatch_logging']} | {r['s3_logging']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

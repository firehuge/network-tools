"""AWS CloudWatch Logs CIS 4.x Metric Filter Coverage Auditor (sandbox Moto).

Audits CloudWatch Logs metric filters via logs.describe_metric_filters against core
CIS AWS Foundations 4.x security detections: root account usage, unauthorized API calls,
IAM policy changes, and Security Group/NACL network perimeter changes.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_CIS_REQUIRED_SIGNATURES: dict[str, tuple[str, ...]] = {
    "root_usage": ("root", "useridentity.type"),
    "unauthorized_api": ("unauthorizedoperation", "accessdenied"),
    "iam_changes": ("putrolepolicy", "attachrolepolicy", "iam"),
    "network_sg_nacl": ("authorizesecuritygroup", "createnetworkacl", "securitygroup"),
}

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("log_group_name", "CloudWatch Log Group name", "text"),
    ("metric_filter_count", "Total metric filters on the log group", "int"),
    ("covered_cis_controls", "Count of core CIS 4.x detections covered (out of 4)", "int"),
    ("missing_cis_controls", "List of missing CIS 4.x detection categories", "list"),
    ("risk_level", "Overall CloudWatch metric filter coverage risk level", "enum"),
    ("findings", "List of CIS 4.x metric filter gap findings", "list"),
]


def evaluate_cw_log_metric_filters(log_group_name: str, metric_filters: list[dict[str, Any]]) -> dict[str, Any]:
    patterns_blob = " ".join(str(m.get("filterPattern") or "").lower() for m in metric_filters)
    missing: list[str] = []
    covered = 0
    for ctrl, tokens in _CIS_REQUIRED_SIGNATURES.items():
        if any(tok in patterns_blob for tok in tokens):
            covered += 1
        else:
            missing.append(ctrl)

    findings = [f"Missing CIS 4.x CloudWatch Logs metric filter for '{m}'" for m in missing]
    if covered == 0:
        risk = "high"
    elif missing:
        risk = "medium"
    else:
        risk = "pass"

    row = {
        "log_group_name": log_group_name,
        "metric_filter_count": len(metric_filters),
        "covered_cis_controls": covered,
        "missing_cis_controls": missing,
        "risk_level": risk,
        "findings": findings,
    }
    return {
        "auditor": "fw_enterprise_aws_cloudwatch_log_metric_filter_sim",
        "mode": "sandbox",
        "log_group_count": 1,
        "covered_cis_controls": covered,
        "missing_control_count": len(missing),
        "high_risk_count": 1 if risk == "high" else 0,
        "results": [row],
    }


def audit_aws_cw_log_metric_filters(logs_client: Any, log_group_name: str) -> dict[str, Any]:
    mfs = list(logs_client.describe_metric_filters(logGroupName=log_group_name).get("metricFilters") or [])
    return evaluate_cw_log_metric_filters(log_group_name, mfs)


@router.post("/api/v1/network/aws-cw-metric-filter/audit")
async def api_aws_cw_metric_filter_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    lg = str(payload.get("log_group_name") or "/aws/cloudtrail/default")
    mfs = payload.get("metric_filters")
    if isinstance(mfs, list):
        return JSONResponse(evaluate_cw_log_metric_filters(lg, mfs))
    return JSONResponse(evaluate_cw_log_metric_filters(lg, []))


@router.get("/network/aws-cw-metric-filter/export.md")
async def ui_aws_cw_metric_filter_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS CloudWatch Logs CIS 4.x Metric Filter Auditor (sandbox)\n\n"
        "Audits CloudWatch Logs metric filters for CIS 4.x root, unauthorized API, IAM, and SG/NACL detections.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

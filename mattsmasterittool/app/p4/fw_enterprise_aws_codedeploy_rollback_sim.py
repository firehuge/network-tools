"""AWS CodeDeploy Deployment Group Auto-Rollback Resilience Auditor (sandbox Moto).

Audits AWS CodeDeploy deployment groups via codedeploy.list_applications,
list_deployment_groups, and get_deployment_group for disabled auto-rollback.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("deployment_group", "CodeDeploy deployment group name", "text"),
    ("auto_rollback_enabled", "Whether autoRollbackConfiguration.enabled is True", "bool"),
    ("rollback_events", "Configured auto-rollback trigger events", "list"),
    ("risk_level", "Overall CodeDeploy deployment safety risk level", "enum"),
    ("findings", "List of CodeDeploy rollback resilience findings", "list"),
]


def evaluate_codedeploy_groups(groups: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in groups:
        gname = str(item.get("deploymentGroupName") or item.get("deployment_group") or "")
        rb = item.get("autoRollbackConfiguration") if isinstance(item.get("autoRollbackConfiguration"), dict) else {}
        enabled = bool(rb.get("enabled", False))
        events = [str(e) for e in (rb.get("events") if isinstance(rb.get("events"), list) else [])]

        findings: list[str] = []
        if not enabled:
            findings.append(f"CodeDeploy group '{gname}' has autoRollbackConfiguration disabled")
        elif "DEPLOYMENT_FAILURE" not in events:
            findings.append(f"CodeDeploy group '{gname}' auto-rollback does not include DEPLOYMENT_FAILURE")

        if not enabled:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "deployment_group": gname,
            "auto_rollback_enabled": enabled,
            "rollback_events": events,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_codedeploy_rollback_sim",
        "mode": "sandbox",
        "group_count": len(rows),
        "no_rollback_count": sum(1 for r in rows if not r["auto_rollback_enabled"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_codedeploy_groups(codedeploy_client: Any) -> dict[str, Any]:
    apps = codedeploy_client.list_applications().get("applications", [])
    detailed: list[dict[str, Any]] = []
    for app_name in apps:
        for dg_name in codedeploy_client.list_deployment_groups(applicationName=app_name).get("deploymentGroups", []):
            info = codedeploy_client.get_deployment_group(applicationName=app_name, deploymentGroupName=dg_name).get("deploymentGroupInfo", {})
            if info:
                detailed.append(info)
    return evaluate_codedeploy_groups(detailed)


@router.post("/api/v1/network/aws-codedeploy-rollback/audit")
async def api_aws_codedeploy_rollback_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    groups = payload.get("groups") if isinstance(payload, dict) and isinstance(payload.get("groups"), list) else []
    return JSONResponse(evaluate_codedeploy_groups(groups))


@router.get("/network/aws-codedeploy-rollback/report.md")
async def ui_aws_codedeploy_rollback_markdown() -> PlainTextResponse:
    sample = evaluate_codedeploy_groups([
        {"deploymentGroupName": "prod-web", "autoRollbackConfiguration": {"enabled": True, "events": ["DEPLOYMENT_FAILURE"]}}
    ])
    lines = ["# AWS CodeDeploy Auto-Rollback Audit (sandbox)", "", "| Deployment Group | Auto-Rollback | Events | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['deployment_group']} | {r['auto_rollback_enabled']} | {','.join(r['rollback_events'])} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

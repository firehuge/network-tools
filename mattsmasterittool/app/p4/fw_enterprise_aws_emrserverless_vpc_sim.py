"""AWS EMR Serverless Application VPC Network Auditor (sandbox Moto).

Audits EMR Serverless applications via emr-serverless.list_applications and
emr-serverless.get_application for applications without a VPC network
configuration (no customer subnets or security groups).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("application_name", "EMR Serverless application name", "text"),
    ("vpc_configured", "Whether the application has a VPC network configuration", "bool"),
    ("subnet_count", "Number of VPC subnets configured for the application", "int"),
    ("risk_level", "Overall EMR Serverless network risk level", "enum"),
    ("findings", "List of EMR Serverless network findings", "list"),
]


def evaluate_emr_serverless_apps(apps: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for app in apps:
        if not isinstance(app, dict):
            continue
        name = str(app.get("name") or app.get("application_name") or app.get("id") or "")
        net = app.get("networkConfiguration") if isinstance(app.get("networkConfiguration"), dict) else {}
        subnets = net.get("subnetIds") if isinstance(net.get("subnetIds"), list) else []
        sgs = net.get("securityGroupIds") if isinstance(net.get("securityGroupIds"), list) else []
        vpc = bool(subnets) and bool(sgs)
        findings: list[str] = []
        if not vpc:
            findings.append(f"EMR Serverless application '{name}' has no VPC network configuration; attach subnets and security groups")
        rows.append({
            "application_name": name,
            "vpc_configured": vpc,
            "subnet_count": len(subnets),
            "risk_level": "pass" if vpc else "medium",
            "findings": findings,
        })
    return {
        "auditor": "fw_enterprise_aws_emrserverless_vpc_sim",
        "mode": "sandbox",
        "application_count": len(rows),
        "no_vpc_count": sum(1 for r in rows if not r["vpc_configured"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_emrserverless_vpc(emr_serverless_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for app in emr_serverless_client.list_applications().get("applications", []):
        app_id = app.get("id")
        detail = dict(app)
        if app_id:
            got = emr_serverless_client.get_application(applicationId=app_id).get("application", {})
            detail.update(got if isinstance(got, dict) else {})
        detailed.append(detail)
    return evaluate_emr_serverless_apps(detailed)


@router.post("/api/v1/network/aws-emrserverless-vpc/audit")
async def api_aws_emrserverless_vpc_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    apps = payload.get("applications") if isinstance(payload, dict) and isinstance(payload.get("applications"), list) else []
    return JSONResponse(evaluate_emr_serverless_apps(apps))


@router.get("/network/aws-emrserverless-vpc/report.md")
async def ui_aws_emrserverless_vpc_markdown() -> PlainTextResponse:
    sample = evaluate_emr_serverless_apps([{"name": "app-vpc", "networkConfiguration": {"subnetIds": ["subnet-example"], "securityGroupIds": ["sg-example"]}}])
    lines = ["# AWS EMR Serverless VPC Network Audit (sandbox)", "", "| Application | VPC Configured | Subnets | Risk |", "| --- | --- | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['application_name']} | {r['vpc_configured']} | {r['subnet_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

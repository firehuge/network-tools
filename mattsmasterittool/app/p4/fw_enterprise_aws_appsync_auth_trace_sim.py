"""AWS AppSync GraphQL Authentication & X-Ray Tracing Auditor (sandbox Moto).

Audits AWS AppSync GraphQL APIs via appsync.list_graphql_apis for static
API_KEY authentication exposure and disabled X-Ray distributed tracing.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("api_name", "AppSync GraphQL API name", "text"),
    ("authentication_type", "Primary authenticationType (AWS_IAM, AMAZON_COGNITO_USER_POOLS, API_KEY, etc.)", "text"),
    ("xray_enabled", "Whether X-Ray tracing is enabled on the GraphQL API", "bool"),
    ("risk_level", "Overall AppSync API security risk level", "enum"),
    ("findings", "List of AppSync authentication and telemetry findings", "list"),
]


def evaluate_appsync_apis(apis: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in apis:
        name = str(item.get("name") or item.get("api_name") or "")
        auth = str(item.get("authenticationType") or "API_KEY").upper()
        xray = bool(item.get("xrayEnabled", False))

        findings: list[str] = []
        if auth == "API_KEY":
            findings.append(f"AppSync API '{name}' uses static API_KEY authentication (prefer AWS_IAM, Cognito, or OIDC)")
        if not xray:
            findings.append(f"AppSync API '{name}' has X-Ray tracing disabled")

        if auth == "API_KEY":
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "api_name": name,
            "authentication_type": auth,
            "xray_enabled": xray,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_appsync_auth_trace_sim",
        "mode": "sandbox",
        "api_count": len(rows),
        "api_key_auth_count": sum(1 for r in rows if r["authentication_type"] == "API_KEY"),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_appsync_apis(appsync_client: Any) -> dict[str, Any]:
    apis = appsync_client.list_graphql_apis().get("graphqlApis", [])
    return evaluate_appsync_apis(apis)


@router.post("/api/v1/network/aws-appsync-auth-trace/audit")
async def api_aws_appsync_auth_trace_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    apis = payload.get("apis") if isinstance(payload, dict) and isinstance(payload.get("apis"), list) else []
    return JSONResponse(evaluate_appsync_apis(apis))


@router.get("/network/aws-appsync-auth-trace/report.md")
async def ui_aws_appsync_auth_trace_markdown() -> PlainTextResponse:
    sample = evaluate_appsync_apis([
        {"name": "graphql-prod", "authenticationType": "AWS_IAM", "xrayEnabled": True}
    ])
    lines = ["# AWS AppSync GraphQL Auth & Tracing Audit (sandbox)", "", "| API | Auth Type | X-Ray | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['api_name']} | {r['authentication_type']} | {r['xray_enabled']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

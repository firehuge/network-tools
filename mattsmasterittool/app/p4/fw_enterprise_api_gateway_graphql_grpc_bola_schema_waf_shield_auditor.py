"""Enterprise API Gateway (Kong / Apigee / AWS API GW) Schema, GraphQL & BOLA Auditor.

Evaluates enterprise API gateways for strict OpenAPI/JSON-schema request
validation (blocking shadow/zombie endpoints), GraphQL query-depth/complexity
and introspection caps, OAuth2/JWT signature + BOLA object-level authz checks,
per-tenant token-bucket rate limiting, and SIEM shadow-API/BOLA-probe alerting.
Aligned with OWASP API Security Top 10 (2023) & NIST SP 800-204.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_APIGW_BOLA = [
    ("api_gateway_domain", "Enterprise public or partner API gateway domain", "text"),
    ("api_gw_stack", "API Gateway Stack (Kong Enterprise, Google Apigee, AWS API GW, Cloudflare API Shield)", "text"),
    ("openapi_schema_shadow_blocked", "Strict OpenAPI/gRPC schema validation blocks undocumented shadow/zombie API routes", "bool"),
    ("graphql_depth_introspect_locked", "GraphQL production endpoints disable introspection and enforce query depth/cost caps", "bool"),
    ("jwt_oauth2_bola_authz_enforced", "Gateway validates JWT signatures/scopes and enforces BOLA object-level tenant checks", "bool"),
    ("per_tenant_token_bucket_capped", "Per-API-key/tenant token-bucket rate limits block scraping and API resource exhaustion", "bool"),
    ("shadow_api_bola_probe_siem", "Schema violations, BOLA enumeration spikes and 429 floods alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified API gateway OpenAPI schema, GraphQL & BOLA security findings", "text"),
]

_DEMO_APIGW = [
    {
        "api_gateway_domain": "prod-api-kong-apishield-openapi-bola",
        "api_gw_stack": "Kong Enterprise + Cloudflare API Shield (OpenAPI Strict + GQL Cap + JWT/BOLA + Rate)",
        "openapi_schema_shadow_blocked": True,
        "graphql_depth_introspect_locked": True,
        "jwt_oauth2_bola_authz_enforced": True,
        "per_tenant_token_bucket_capped": True,
        "shadow_api_bola_probe_siem": True,
    },
    {
        "api_gateway_domain": "legacy-api-gw-no-schema-open-graphql",
        "api_gw_stack": "Passthrough API GW (No OpenAPI Validation / Open GQL Introspection / Static Keys)",
        "openapi_schema_shadow_blocked": False,
        "graphql_depth_introspect_locked": False,
        "jwt_oauth2_bola_authz_enforced": False,
        "per_tenant_token_bucket_capped": False,
        "shadow_api_bola_probe_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_api_gw_openapi_graphql_bola(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_APIGW
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("jwt_oauth2_bola_authz_enforced", False):
            risk += 30
            notes.append("Missing JWT/BOLA object-level authorization lets attackers enumerate cross-tenant customer records (API1:2023)")
        if not item.get("openapi_schema_shadow_blocked", False):
            risk += 25
            notes.append("Lack of OpenAPI schema enforcement exposes unmonitored shadow/zombie APIs & mass-assignment bugs")
        if not item.get("graphql_depth_introspect_locked", False):
            risk += 20
            notes.append("Unbounded GraphQL queries & open introspection enable nested-query DoS and full schema discovery")
        if not item.get("per_tenant_token_bucket_capped", False):
            risk += 15
            notes.append("Missing per-tenant rate caps allows high-speed automated data scraping & API4 resource exhaustion")
        if not item.get("shadow_api_bola_probe_siem", False):
            risk += 10
            notes.append("API schema-reject and BOLA enumeration anomalies not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "api_gateway_domain": str(item.get("api_gateway_domain", "unknown")),
            "api_gw_stack": str(item.get("api_gw_stack", "unknown")),
            "openapi_schema_shadow_blocked": bool(item.get("openapi_schema_shadow_blocked", False)),
            "graphql_depth_introspect_locked": bool(item.get("graphql_depth_introspect_locked", False)),
            "jwt_oauth2_bola_authz_enforced": bool(item.get("jwt_oauth2_bola_authz_enforced", False)),
            "per_tenant_token_bucket_capped": bool(item.get("per_tenant_token_bucket_capped", False)),
            "shadow_api_bola_probe_siem": bool(item.get("shadow_api_bola_probe_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_api_gateway_graphql_grpc_bola_schema_waf_shield_auditor",
        "standards": ["OWASP API Security Top 10 (2023)", "NIST SP 800-204"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise API Gateway (Kong / Apigee / AWS API GW) Schema, GraphQL & BOLA Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **API Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| API Gateway | Stack | OpenAPI | GQL Cap | JWT/BOLA | Rate Cap | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['api_gateway_domain']} | {r['api_gw_stack']} | "
            f"{'Yes' if r['openapi_schema_shadow_blocked'] else 'No'} | "
            f"{'Yes' if r['graphql_depth_introspect_locked'] else 'No'} | "
            f"{'Yes' if r['jwt_oauth2_bola_authz_enforced'] else 'No'} | "
            f"{'Yes' if r['per_tenant_token_bucket_capped'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/api-gw-openapi-graphql-bola-sec/audit")
async def api_audit_apigw_bola(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_api_gw_openapi_graphql_bola(body.get("items"))


@router.post("/network/api-gw-openapi-graphql-bola-sec.md", response_class=PlainTextResponse)
async def md_audit_apigw_bola(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_api_gw_openapi_graphql_bola(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

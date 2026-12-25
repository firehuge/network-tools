"""Enterprise API Gateway, GraphQL Depth-Limit & gRPC Reflection Firewall Auditor.

Evaluates external and internal API gateways (Kong, Apigee, AWS API Gateway,
Envoy) for OpenAPI positive schema enforcement, GraphQL introspection disable +
depth/complexity caps, gRPC server reflection disable + mTLS, per-token BOLA
rate-limiting, and SIEM API-abuse telemetry.
Aligned with OWASP API Security Top 10 (2023) and NIST SP 800-204.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_APIGW_WAF = [
    ("api_gateway", "Enterprise API gateway or edge GraphQL/gRPC ingress name", "text"),
    ("gateway_stack", "Stack (Kong Enterprise, Google Apigee, AWS API GW + WAF, Envoy)", "text"),
    ("openapi_schema_enforced", "Edge gateway enforces positive OpenAPI/Protobuf schema validation on requests", "bool"),
    ("graphql_depth_introspect_locked", "GraphQL introspection disabled in prod with strict query-depth & cost caps", "bool"),
    ("grpc_reflection_off_mtls", "gRPC server reflection disabled in prod; service-to-service enforces mTLS", "bool"),
    ("per_token_bola_rate_limits", "Per-subject JWT/OAuth2 rate limits & anomaly detection block BOLA scraping", "bool"),
    ("api_abuse_logs_siem", "Schema rejects, GraphQL complexity blocks and 401/403 spikes streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified API gateway, GraphQL & gRPC perimeter findings", "text"),
]

_DEMO_APIGW = [
    {
        "api_gateway": "prod-kong-graphql-grpc-edge",
        "gateway_stack": "Kong Enterprise + Envoy + OpenAPI Schema WAF",
        "openapi_schema_enforced": True,
        "graphql_depth_introspect_locked": True,
        "grpc_reflection_off_mtls": True,
        "per_token_bola_rate_limits": True,
        "api_abuse_logs_siem": True,
    },
    {
        "api_gateway": "legacy-public-graphql-open",
        "gateway_stack": "Direct GraphQL/gRPC Ingress (Introspection On)",
        "openapi_schema_enforced": False,
        "graphql_depth_introspect_locked": False,
        "grpc_reflection_off_mtls": False,
        "per_token_bola_rate_limits": False,
        "api_abuse_logs_siem": False,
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


def audit_api_gateway_graphql_grpc(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_APIGW
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("openapi_schema_enforced", False):
            risk += 25
            notes.append("API gateway lacks positive OpenAPI/Protobuf schema enforcement")
        if not item.get("graphql_depth_introspect_locked", False):
            risk += 25
            notes.append("Production GraphQL exposes introspection or lacks query-depth/cost caps")
        if not item.get("grpc_reflection_off_mtls", False):
            risk += 20
            notes.append("gRPC reflection enabled in prod or lacks strict mTLS enforcement")
        if not item.get("per_token_bola_rate_limits", False):
            risk += 15
            notes.append("No per-subject JWT rate limits to stop BOLA/IDOR bulk enumeration")
        if not item.get("api_abuse_logs_siem", False):
            risk += 15
            notes.append("API schema rejects and abuse telemetry not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "api_gateway": str(item.get("api_gateway", "unknown")),
            "gateway_stack": str(item.get("gateway_stack", "unknown")),
            "openapi_schema_enforced": bool(item.get("openapi_schema_enforced", False)),
            "graphql_depth_introspect_locked": bool(item.get("graphql_depth_introspect_locked", False)),
            "grpc_reflection_off_mtls": bool(item.get("grpc_reflection_off_mtls", False)),
            "per_token_bola_rate_limits": bool(item.get("per_token_bola_rate_limits", False)),
            "api_abuse_logs_siem": bool(item.get("api_abuse_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_zero_trust_api_gateway_graphql_grpc_waf_auditor",
        "standards": ["OWASP API Security Top 10 (2023)", "NIST SP 800-204"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise API Gateway, GraphQL Depth-Limit & gRPC Reflection Firewall Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **API Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Gateway | Stack | OpenAPI | GraphQL Lock | gRPC mTLS | BOLA Rate | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['api_gateway']} | {r['gateway_stack']} | "
            f"{'Yes' if r['openapi_schema_enforced'] else 'No'} | "
            f"{'Yes' if r['graphql_depth_introspect_locked'] else 'No'} | "
            f"{'Yes' if r['grpc_reflection_off_mtls'] else 'No'} | "
            f"{'Yes' if r['per_token_bola_rate_limits'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/api-gw-graphql-grpc-waf-perimeter/audit")
async def api_audit_apigw_waf(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_api_gateway_graphql_grpc(body.get("items"))


@router.post("/network/api-gw-graphql-grpc-waf-perimeter.md", response_class=PlainTextResponse)
async def md_audit_apigw_waf(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_api_gateway_graphql_grpc(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""GraphQL, gRPC & OpenAPI Schema-Enforced API Gateway WAF Auditor.

Evaluates API gateways and WAAP edges for positive OpenAPI/Protobuf schema
validation, GraphQL introspection disablement + depth/batch caps, per-token
BOLA rate-limiting, service-to-service gRPC mTLS, and shadow API discovery.
Aligned with OWASP API Top 10 2023 and NIST SP 800-204.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_GQL_GRPC_WAF = [
    ("api_gateway", "API gateway or WAAP policy domain name", "text"),
    ("protocol_stack", "Protocols (GraphQL, gRPC, REST OpenAPI)", "text"),
    ("positive_schema_validated", "Positive OpenAPI/Protobuf schema validation enforced at edge", "bool"),
    ("graphql_introspection_depth_cap", "Prod GraphQL introspection disabled with depth & batch caps", "bool"),
    ("per_token_bola_ratelimit", "Per-token rate-limiting and BOLA anomaly detection active", "bool"),
    ("grpc_mtls_enforced", "Internal and partner gRPC channels enforce strict mTLS", "bool"),
    ("shadow_api_discovery_active", "Continuous shadow and zombie API endpoint discovery enabled", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified GraphQL/gRPC schema WAF findings", "text"),
]

_DEMO_GQL = [
    {
        "api_gateway": "prod-kong-envoy-waap-edge",
        "protocol_stack": "GraphQL + gRPC + OpenAPI v3",
        "positive_schema_validated": True,
        "graphql_introspection_depth_cap": True,
        "per_token_bola_ratelimit": True,
        "grpc_mtls_enforced": True,
        "shadow_api_discovery_active": True,
    },
    {
        "api_gateway": "legacy-public-graphql-open",
        "protocol_stack": "GraphQL + Unvalidated REST",
        "positive_schema_validated": False,
        "graphql_introspection_depth_cap": False,
        "per_token_bola_ratelimit": False,
        "grpc_mtls_enforced": False,
        "shadow_api_discovery_active": False,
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


def audit_graphql_grpc_schema_waf(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_GQL
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("positive_schema_validated", False):
            risk += 25
            notes.append("API gateway lacks positive OpenAPI/Protobuf schema enforcement")
        if not item.get("graphql_introspection_depth_cap", False):
            risk += 25
            notes.append("Prod GraphQL allows introspection or unbounded nested/batched queries")
        if not item.get("per_token_bola_ratelimit", False):
            risk += 20
            notes.append("Missing per-token rate-limiting and BOLA scraping detection")
        if not item.get("grpc_mtls_enforced", False):
            risk += 15
            notes.append("gRPC endpoints lack strict mutual TLS authentication")
        if not item.get("shadow_api_discovery_active", False):
            risk += 15
            notes.append("No continuous shadow/zombie API discovery on edge traffic")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "api_gateway": str(item.get("api_gateway", "unknown")),
            "protocol_stack": str(item.get("protocol_stack", "unknown")),
            "positive_schema_validated": bool(item.get("positive_schema_validated", False)),
            "graphql_introspection_depth_cap": bool(item.get("graphql_introspection_depth_cap", False)),
            "per_token_bola_ratelimit": bool(item.get("per_token_bola_ratelimit", False)),
            "grpc_mtls_enforced": bool(item.get("grpc_mtls_enforced", False)),
            "shadow_api_discovery_active": bool(item.get("shadow_api_discovery_active", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_api_graphql_grpc_schema_waf_enforcement_auditor",
        "standards": ["OWASP API Top 10 2023", "NIST SP 800-204"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# GraphQL, gRPC & OpenAPI Schema-Enforced API Gateway WAF Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **API Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Gateway | Protocols | Schema WAF | GQL Depth Cap | BOLA Limit | gRPC mTLS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['api_gateway']} | {r['protocol_stack']} | "
            f"{'Yes' if r['positive_schema_validated'] else 'No'} | "
            f"{'Yes' if r['graphql_introspection_depth_cap'] else 'No'} | "
            f"{'Yes' if r['per_token_bola_ratelimit'] else 'No'} | "
            f"{'Yes' if r['grpc_mtls_enforced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/graphql-grpc-schema-waf/audit")
async def api_audit_gql_grpc(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_graphql_grpc_schema_waf(body.get("items"))


@router.post("/network/graphql-grpc-schema-waf.md", response_class=PlainTextResponse)
async def md_audit_gql_grpc(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_graphql_grpc_schema_waf(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

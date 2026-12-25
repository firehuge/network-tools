"""Enterprise API Gateway & WAAP Schema Validation, GraphQL & BOLA Rate-Limit Auditor.

Evaluates edge API gateways and WAAPs (Cloudflare API Shield, F5 Distributed
Cloud, AWS WAF/API GW, Kong, Apigee) for positive-security OpenAPI schema
enforcement blocking shadow APIs, GraphQL depth/introspection caps, adaptive
BOLA/scraping rate limits, edge mTLS/OAuth2 JWT verification, and SIEM alerts.
Aligned with OWASP API Security Top 10 (2023) and NIST SP 800-228.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_API_WAAP = [
    ("api_gateway_cluster", "Enterprise edge API gateway or WAAP policy cluster", "text"),
    ("waap_platform", "API Gateway / WAAP (Cloudflare API Shield, F5 XC, AWS WAF, Kong, Apigee)", "text"),
    ("openapi_schema_enforced", "Positive-security OpenAPI/JSON schema validation blocks undocumented shadow APIs", "bool"),
    ("graphql_depth_introspection_capped", "GraphQL endpoints disable prod introspection and enforce query-depth/cost caps", "bool"),
    ("bola_adaptive_rate_limiting", "Per-token and per-client adaptive rate limits block BOLA/IDOR enumeration & scraping", "bool"),
    ("edge_mtls_or_jwt_verified", "Edge gateway enforces mTLS or cryptographic OAuth2/JWT signature verification", "bool"),
    ("api_abuse_blocks_siem", "API schema violations, BOLA spikes and shadow-endpoint probes stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified API Gateway / WAAP schema, GraphQL & BOLA findings", "text"),
]

_DEMO_API_WAAP = [
    {
        "api_gateway_cluster": "prod-cloudflare-apishield-kong-edge",
        "waap_platform": "Cloudflare API Shield + Kong Enterprise (OpenAPI Schema + JWT + BOLA Limits)",
        "openapi_schema_enforced": True,
        "graphql_depth_introspection_capped": True,
        "bola_adaptive_rate_limiting": True,
        "edge_mtls_or_jwt_verified": True,
        "api_abuse_blocks_siem": True,
    },
    {
        "api_gateway_cluster": "legacy-unprotected-rest-graphql-gw",
        "waap_platform": "Direct Reverse-Proxy API (Open GraphQL Introspection / No Schema / No Rate Limit)",
        "openapi_schema_enforced": False,
        "graphql_depth_introspection_capped": False,
        "bola_adaptive_rate_limiting": False,
        "edge_mtls_or_jwt_verified": False,
        "api_abuse_blocks_siem": False,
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


def audit_api_gw_waap_schema_bola(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_API_WAAP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("edge_mtls_or_jwt_verified", False):
            risk += 30
            notes.append("Edge gateway lacks cryptographic JWT/mTLS auth verification before forwarding to backends")
        if not item.get("bola_adaptive_rate_limiting", False):
            risk += 25
            notes.append("Missing per-token/client rate limits exposes APIs to BOLA/IDOR bulk data scraping")
        if not item.get("openapi_schema_enforced", False):
            risk += 20
            notes.append("No OpenAPI schema enforcement leaves undocumented shadow/zombie APIs reachable")
        if not item.get("graphql_depth_introspection_capped", False):
            risk += 15
            notes.append("Open GraphQL introspection or uncapped query depth risks schema leak & DoS")
        if not item.get("api_abuse_blocks_siem", False):
            risk += 10
            notes.append("API gateway schema blocks and BOLA anomalies not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "api_gateway_cluster": str(item.get("api_gateway_cluster", "unknown")),
            "waap_platform": str(item.get("waap_platform", "unknown")),
            "openapi_schema_enforced": bool(item.get("openapi_schema_enforced", False)),
            "graphql_depth_introspection_capped": bool(item.get("graphql_depth_introspection_capped", False)),
            "bola_adaptive_rate_limiting": bool(item.get("bola_adaptive_rate_limiting", False)),
            "edge_mtls_or_jwt_verified": bool(item.get("edge_mtls_or_jwt_verified", False)),
            "api_abuse_blocks_siem": bool(item.get("api_abuse_blocks_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_api_gateway_waf_graphql_bola_rate_limit_schema_auditor",
        "standards": ["OWASP API Security Top 10 (2023)", "NIST SP 800-228 (API Protection)"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise API Gateway & WAAP Schema Validation, GraphQL & BOLA Rate-Limit Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **API Gateways Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| API Gateway | Platform | OpenAPI | GraphQL Cap | BOLA Limit | Edge Auth | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['api_gateway_cluster']} | {r['waap_platform']} | "
            f"{'Yes' if r['openapi_schema_enforced'] else 'No'} | "
            f"{'Yes' if r['graphql_depth_introspection_capped'] else 'No'} | "
            f"{'Yes' if r['bola_adaptive_rate_limiting'] else 'No'} | "
            f"{'Yes' if r['edge_mtls_or_jwt_verified'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/api-gw-waap-schema-graphql-bola/audit")
async def api_audit_api_waap(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_api_gw_waap_schema_bola(body.get("items"))


@router.post("/network/api-gw-waap-schema-graphql-bola.md", response_class=PlainTextResponse)
async def md_audit_api_waap(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_api_gw_waap_schema_bola(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

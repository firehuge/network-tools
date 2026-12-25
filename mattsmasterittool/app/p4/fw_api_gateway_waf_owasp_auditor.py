"""API Gateway & WAF OWASP API Security Top 10 Protection Auditor.

Audits external/partner API gateway routes against OWASP API Top 10 (2023)
and PCI-DSS 4.0 Req 6.4.2 for:
- WAF running in detect-only instead of active blocking mode
- Missing mTLS or OAuth2/OIDC strong client authentication
- Missing OpenAPI schema validation at edge
- Missing per-client rate-limiting / credential-stuffing bot defense
- Missing shadow/zombie API discovery.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_API_GW_WAF = [
    ("apis_evaluated", "Total API gateway routes audited", "int"),
    ("api_waf_score", "OWASP API Top 10 / WAF protection score (0-100)", "int"),
    ("waf_not_blocking", "APIs without WAF in active blocking mode", "int"),
    ("unauthenticated_apis", "APIs lacking mTLS or OAuth2/OIDC auth enforcement", "int"),
    ("unvalidated_schemas", "APIs without edge OpenAPI schema validation", "int"),
    ("owasp_api_ready", "True when score >= 85 and zero unauthenticated/non-blocking criticals", "bool"),
]


def audit_api_gateway_waf(apis: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(apis or [])
    findings: list[dict[str, Any]] = []
    no_block = 0
    no_auth = 0
    no_schema = 0
    penalties = 0

    for a in items:
        name = str(a.get("name", "unnamed-api"))
        schema = bool(a.get("openapi_schema_enforced", False))
        auth = bool(a.get("mtls_or_oauth2_required", False))
        ratelimit = bool(a.get("rate_limit_per_client", False))
        bot = bool(a.get("bot_mitigation_active", False))
        blocking = bool(a.get("waf_blocking_mode", False))
        shadow = bool(a.get("shadow_api_discovery", False))

        issues: list[str] = []
        sev = "low"

        if not auth:
            no_auth += 1
            penalties += 30
            sev = "critical"
            issues.append("API gateway lacks mTLS or OAuth2/OIDC enforcement (OWASP API2)")
        if not blocking:
            no_block += 1
            penalties += 25
            sev = "critical"
            issues.append("WAF not in active blocking mode (PCI-DSS 4.0 Req 6.4.2)")
        if not schema:
            no_schema += 1
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append("OpenAPI positive-security schema validation not enforced")
        if not ratelimit or not bot:
            penalties += 15
            if sev == "low":
                sev = "medium"
            issues.append("Per-client rate-limiting or automated bot mitigation missing (OWASP API4)")
        if not shadow:
            penalties += 10
            issues.append("Shadow/zombie API discovery not active (OWASP API9)")

        if issues:
            findings.append({"api": name, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "apis_evaluated": len(items),
        "api_waf_score": score,
        "waf_not_blocking": no_block,
        "unauthenticated_apis": no_auth,
        "unvalidated_schemas": no_schema,
        "owasp_api_ready": score >= 85 and no_auth == 0 and no_block == 0,
        "findings": findings,
    }


def render_api_gateway_waf_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# API Gateway & WAF OWASP API Top 10 Protection Audit",
        f"- **APIs Audited:** `{res['apis_evaluated']}` | **Score:** `{res['api_waf_score']}/100` (OWASP Ready: `{res['owasp_api_ready']}`)",
        f"- **Unauthenticated APIs:** `{res['unauthenticated_apis']}` | **WAF Not Blocking:** `{res['waf_not_blocking']}` | **No Schema Validation:** `{res['unvalidated_schemas']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['api']}`**: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/api-gateway-waf-owasp/audit")
async def api_audit_api_gw_waf(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_api_gateway_waf(body.get("apis"))
    return JSONResponse(res)


@router.post("/network/api-gateway-waf-owasp/audit.md")
async def ui_audit_api_gw_waf_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_api_gateway_waf(body.get("apis"))
    return PlainTextResponse(render_api_gateway_waf_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

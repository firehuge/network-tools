"""API Gateway, Service-Ingress mTLS & OAuth2/JWT Auditor (OWASP API Top 10 / NIST SP 800-204B).

Audits Kong, NGINX/NGINX Plus, Envoy, AWS API Gateway, Apigee, and F5 BIG-IP API ingress:
- Client Mutual TLS (mTLS) + TLS 1.2/1.3 enforcement (no TLS 1.0/1.1 or cleartext bypass).
- OAuth2 / OIDC JWT signature & JWKS validation (no anonymous upstream bypass).
- Per-client / per-route rate limiting & burst quotas (OWASP API4 resource protection).
- Payload-size caps, OpenAPI schema validation & strict CORS (no wildcard + credentials).
- Upstream backend TLS verification (`proxy_ssl_verify on`) & trusted forwarding boundary.
- Structured API access & 401/403/429 auth-failure logging to SIEM.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_API_GATEWAY_MTLS = (
    ("vendor", "Detected or specified API gateway / ingress platform"),
    ("api_gw_score", "NIST SP 800-204B / OWASP API gateway security score (0-100)", "int"),
    ("api_gw_grade", "API gateway security letter grade (A-F)"),
    ("nist_800_204b_ready", "Whether API gateway meets NIST SP 800-204B & OWASP API Top 10 baseline", "bool"),
    ("checks", "Per-control API gateway mTLS, JWT & rate-limit check outcomes", "list"),
    ("recommendations", "Prioritized API gateway & ingress hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def _detect_vendor(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("ssl_verify_client", "limit_req_zone", "proxy_ssl_verify")):
        return "nginx_ingress"
    if any(k in low for k in ("require_client_certificate", "envoy.filters", "jwt_authn")):
        return "envoy_gateway"
    if any(k in low for k in ("kong", "plugins:", "rate-limiting")):
        return "kong_gateway"
    if any(k in low for k in ("x-amazon-apigateway", "apigateway", "throttlingburstlimit")):
        return "aws_api_gateway"
    return "generic"


def audit_api_gateway_mtls(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit API gateway mTLS, OAuth2/JWT, rate-limiting, CORS, and upstream TLS."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty API gateway / ingress configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    weak_tls = bool(re.search(r"\b(?:tlsv1\.0|tlsv1\.1|sslv3|ssl_verify_client\s+off)\b", low))
    client_mtls = (
        bool(
            re.search(
                r"\b(?:ssl_verify_client\s+on|require_client_certificate:\s*true|mtls|mutual-tls|client_certificate)\b",
                low,
            )
        )
        and not weak_tls
    )

    anon_bypass = bool(re.search(r"\b(?:auth_type:\s*none|anonymous_access\s+on|allow_anonymous:\s*true)\b", low))
    jwt_oauth = (
        bool(
            re.search(
                r"\b(?:jwt_authn|jwt-auth|openid-connect|jwks_uri|oauth2|auth_jwt|cognito_user_pools)\b",
                low,
            )
        )
        and not anon_bypass
    )

    rate_limit = bool(
        re.search(
            r"\b(?:limit_req_zone|limit_req|rate-limiting|rate_limit|throttlingburstlimit|local_ratelimit)\b",
            low,
        )
    )

    bad_cors = bool(
        re.search(r"access-control-allow-origin[^\n]*\*", low)
        and re.search(r"access-control-allow-credentials[^\n]*true", low)
    )
    schema_and_limits = (
        bool(
            re.search(
                r"\b(?:client_max_body_size|request-validator|openapi|schema_validation|max_request_bytes)\b",
                low,
            )
        )
        and not bad_cors
    )

    upstream_tls = bool(
        re.search(
            r"\b(?:proxy_ssl_verify\s+on|upstream_tls|validation_context|backend_mtls|ssl_verify:\s*true)\b",
            low,
        )
    )

    api_logging = bool(
        re.search(r"\b(?:syslog|siem|access_log|request_id|x-request-id|audit_log)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "client_mtls_and_modern_tls",
            "status": "pass" if client_mtls else "fail",
            "detail": (
                "Client mTLS enabled with modern TLS (no TLS 1.0/1.1 or disabled client verify)"
                if client_mtls
                else "Client mTLS missing or legacy TLS 1.0/1.1 / disabled verify detected"
            ),
        },
        {
            "check": "oauth2_jwt_jwks_validation",
            "status": "pass" if jwt_oauth else "fail",
            "detail": (
                "OAuth2 / OIDC JWT signature & JWKS validation enforced on API routes"
                if jwt_oauth
                else "OAuth2/JWT validation missing or anonymous API bypass detected"
            ),
        },
        {
            "check": "per_route_rate_limiting_and_quotas",
            "status": "pass" if rate_limit else "fail",
            "detail": (
                "Per-client / per-route rate limiting and burst quotas enforced (OWASP API4)"
                if rate_limit
                else "API rate limiting / throttling not detected (OWASP API4 DoS risk)"
            ),
        },
        {
            "check": "payload_limits_schema_and_strict_cors",
            "status": "pass" if schema_and_limits else "warn",
            "detail": (
                "Request payload limits / OpenAPI schema validation enforced with safe CORS"
                if schema_and_limits
                else "Missing payload/schema guard or wildcard CORS with credentials detected"
            ),
        },
        {
            "check": "upstream_backend_tls_verification",
            "status": "pass" if upstream_tls else "warn",
            "detail": (
                "Upstream backend TLS / mTLS certificate verification enabled"
                if upstream_tls
                else "Upstream backend TLS verification (`proxy_ssl_verify on`) not detected"
            ),
        },
        {
            "check": "structured_api_audit_logging_to_siem",
            "status": "pass" if api_logging else "warn",
            "detail": (
                "Structured API access and auth-failure logs with request IDs sent to SIEM"
                if api_logging
                else "Structured API SIEM logging not detected"
            ),
        },
    ]

    weights = {
        "client_mtls_and_modern_tls": (25, "Enforce client mTLS and TLS 1.2/1.3 only at the API gateway; disable TLS 1.0/1.1 (NIST SP 800-204B)."),
        "oauth2_jwt_jwks_validation": (25, "Enforce OAuth2/OIDC JWT signature and JWKS issuer validation on every API route; remove anonymous bypasses."),
        "per_route_rate_limiting_and_quotas": (20, "Configure per-client and per-route rate limits and burst caps to mitigate OWASP API4 abuse."),
        "payload_limits_schema_and_strict_cors": (10, "Enforce `client_max_body_size` / OpenAPI schema validation and disallow wildcard CORS with credentials."),
        "upstream_backend_tls_verification": (10, "Enable strict upstream backend TLS/mTLS certificate verification (`proxy_ssl_verify on`)."),
        "structured_api_audit_logging_to_siem": (10, "Forward structured JSON API access logs, 401/403/429 events, and `X-Request-ID` traces to SIEM."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "api_gw_score": score,
        "api_gw_grade": _grade(score),
        "nist_800_204b_ready": client_mtls and jwt_oauth and rate_limit and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_api_gateway_mtls_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# API Gateway, Service-Ingress mTLS & OAuth2/JWT Audit (NIST SP 800-204B)",
        "",
        f"- **Platform:** `{res['vendor']}` | **API Gateway Score:** **{res['api_gw_score']} / 100 ({res['api_gw_grade']})**",
        f"- **NIST SP 800-204B / OWASP API Ready:** `{'YES' if res['nist_800_204b_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/api-gateway-mtls/audit")
async def api_network_api_gateway_mtls_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_api_gateway_mtls(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/api-gateway-mtls/audit.md")
async def ui_network_api_gateway_mtls_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_api_gateway_mtls(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported API gateway mTLS audit ({res['vendor']}, {res['api_gw_score']}/100)")
    return Response(
        render_api_gateway_mtls_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-api-gateway-mtls-audit.md"'},
    )

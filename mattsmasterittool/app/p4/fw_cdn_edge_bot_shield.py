"""CDN, Edge WAF, Bot-Management & Origin-Shield Security Auditor (NIST SC-5/SC-7).

Audits Cloudflare, Akamai, AWS CloudFront, Fastly, and Azure Front Door edge configs:
- Origin-shield / origin-lockdown (origin firewall only accepts CDN IP ranges or mTLS client cert, no direct-to-origin bypass).
- Full (strict) origin TLS 1.2+/1.3 with valid origin certificate verification (flags Flexible / cleartext HTTP to origin).
- Bot management / credential-stuffing / L7 rate-limiting rules enabled on auth & API endpoints.
- HSTS, security headers, and strict cache-control (no PII/auth token caching on edge).
- Geo/ASN blocking & managed OWASP WAF ruleset in block/prevent mode.
- Edge request & WAF event logpush/streaming to SIEM.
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

COLS_CDN_EDGE_BOT_SHIELD = (
    ("vendor", "Detected or specified CDN / edge platform"),
    ("cdn_edge_score", "NIST SC-5/SC-7 CDN & origin-shield security score (0-100)", "int"),
    ("cdn_edge_grade", "CDN & edge security letter grade (A-F)"),
    ("origin_shield_ready", "Whether CDN edge meets origin-lockdown & strict TLS baseline", "bool"),
    ("checks", "Per-control CDN & bot-shield security check outcomes", "list"),
    ("recommendations", "Prioritized CDN & origin-shield hardening actions", "list"),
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
    if any(k in low for k in ("cloudflare", "authenticated-origin-pulls", "logpush")):
        return "cloudflare"
    if any(k in low for k in ("cloudfront", "origin-access-control", "aws-waf")):
        return "aws_cloudfront"
    if any(k in low for k in ("akamai", "siteshield", "kona")):
        return "akamai"
    if any(k in low for k in ("fastly", "vcl_", "shield")):
        return "fastly"
    if any(k in low for k in ("frontdoor", "azure")):
        return "azure_front_door"
    return "generic"


def audit_cdn_edge_bot_shield(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit CDN edge WAF, bot management, strict TLS & origin-shield lockdown."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty CDN / edge configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    origin_bypass = bool(re.search(r"\b(?:origin-public-any|direct-to-origin-open|no-origin-acl)\b", low))
    origin_locked = (
        bool(
            re.search(
                r"\b(?:authenticated-origin-pulls|origin-mtls|origin-access-control|siteshield|origin-shield|cdn-ip-allowlist|x-origin-verify)\b",
                low,
            )
        )
        and not origin_bypass
    )

    weak_tls = bool(re.search(r"\b(?:ssl\s+flexible|origin-protocol\s+http-only|tls\s*1\.[01])\b", low))
    strict_tls = (
        bool(
            re.search(
                r"\b(?:ssl\s+strict|full\s*\(strict\)|https-only|min-tls\s*1\.[23]|tls\s*1\.3|origin-https-only)\b",
                low,
            )
        )
        and not weak_tls
    )

    bot_and_ratelimit = bool(
        re.search(
            r"\b(?:bot-management|bot-fight|rate-limit|ratelimit|credential-stuffing|turnstile|js-challenge)\b",
            low,
        )
    )

    waf_blocking = bool(
        re.search(r"\b(?:waf\s+(?:block|prevent|enforce)|owasp-crs\s+block|managed-ruleset\s+block)\b", low)
    )

    cache_and_hsts = bool(
        re.search(r"\b(?:strict-transport-security|hsts|cache-control\s+no-store|bypass-cache-on-cookie|private-no-cache)\b", low)
    )

    edge_logging = bool(
        re.search(r"\b(?:logpush|siem|syslog|realtime-logs|kinesis|s3-access-logs)\b", low)
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "origin_shield_and_mtls_lockdown",
            "status": "pass" if origin_locked else "fail",
            "detail": (
                "Origin locked behind CDN origin-shield / mTLS / IP allowlist (no direct-to-origin bypass)"
                if origin_locked
                else "Origin lockdown (mTLS / Origin Access Control / SiteShield) missing or direct origin exposure detected"
            ),
        },
        {
            "check": "strict_end_to_end_tls_12_13",
            "status": "pass" if strict_tls else "fail",
            "detail": (
                "Full (strict) end-to-end TLS 1.2+/1.3 enforced to origin"
                if strict_tls
                else "Flexible/HTTP origin mode or legacy TLS 1.0/1.1 detected"
            ),
        },
        {
            "check": "bot_management_and_l7_rate_limiting",
            "status": "pass" if bot_and_ratelimit else "fail",
            "detail": (
                "Automated bot management and L7 rate limiting enabled on edge"
                if bot_and_ratelimit
                else "Bot management / L7 rate limiting not detected"
            ),
        },
        {
            "check": "edge_waf_managed_ruleset_blocking",
            "status": "pass" if waf_blocking else "warn",
            "detail": (
                "Managed OWASP edge WAF ruleset running in active block/prevent mode"
                if waf_blocking
                else "Edge WAF block/prevent mode not detected"
            ),
        },
        {
            "check": "hsts_and_sensitive_cache_bypass",
            "status": "pass" if cache_and_hsts else "warn",
            "detail": (
                "HSTS and sensitive/authenticated cache-bypass headers configured"
                if cache_and_hsts
                else "HSTS or sensitive-content cache-bypass controls not detected"
            ),
        },
        {
            "check": "edge_logpush_streaming_to_siem",
            "status": "pass" if edge_logging else "warn",
            "detail": (
                "Edge HTTP/WAF logs streamed to SIEM"
                if edge_logging
                else "Edge Logpush / real-time SIEM log streaming not detected"
            ),
        },
    ]

    weights = {
        "origin_shield_and_mtls_lockdown": (25, "Lock origin firewalls strictly to CDN IP ranges plus Authenticated Origin Pulls (mTLS) / Origin Access Control."),
        "strict_end_to_end_tls_12_13": (25, "Enforce Full (Strict) TLS 1.2+/1.3 end-to-end between clients, CDN edge, and origin servers."),
        "bot_management_and_l7_rate_limiting": (20, "Enable bot management and L7 rate limiting on login, API, and search endpoints."),
        "edge_waf_managed_ruleset_blocking": (15, "Switch managed OWASP WAF rulesets from detect/log-only to active block mode."),
        "hsts_and_sensitive_cache_bypass": (10, "Enforce HSTS and `Cache-Control: no-store` / cookie bypass so authenticated PII is never cached on edge."),
        "edge_logpush_streaming_to_siem": (5, "Stream edge WAF, bot, and HTTP access logs to SIEM via Logpush/Kinesis."),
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
        "cdn_edge_score": score,
        "cdn_edge_grade": _grade(score),
        "origin_shield_ready": origin_locked and strict_tls and bot_and_ratelimit and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_cdn_edge_bot_shield_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# CDN, Edge WAF, Bot-Management & Origin-Shield Audit (NIST SC-5/SC-7)",
        "",
        f"- **Platform:** `{res['vendor']}` | **CDN/Edge Score:** **{res['cdn_edge_score']} / 100 ({res['cdn_edge_grade']})**",
        f"- **Origin-Shield Ready:** `{'YES' if res['origin_shield_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/cdn-edge-bot-shield/audit")
async def api_network_cdn_edge_bot_shield_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_cdn_edge_bot_shield(
            str(body.get("config_text") or ""),
            vendor=str(body.get("vendor") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/cdn-edge-bot-shield/audit.md")
async def ui_network_cdn_edge_bot_shield_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_cdn_edge_bot_shield(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported CDN & origin-shield audit ({res['vendor']}, {res['cdn_edge_score']}/100)")
    return Response(
        render_cdn_edge_bot_shield_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-cdn-edge-bot-shield-audit.md"'},
    )

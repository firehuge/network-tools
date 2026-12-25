"""Multi-Vendor WAF, Reverse-Proxy & OWASP API Security Auditor (PCI-DSS 4.0 Req 6.4.2 / NIST SI-10).

Audits WAF, ADC, and reverse-proxy configurations across F5 BIG-IP AWAF, ModSecurity/OWASP CRS,
NGINX, FortiWeb/FortiGate WAF, and HAProxy/pfSense:
- Active blocking/enforcement mode (not detect-only/transparent).
- OWASP Top 10 signature coverage (SQLi, XSS, RCE, LFI).
- API schema / JSON / HTTP method allow-list enforcement.
- L7 bot defense & per-IP request rate-limiting.
- HTTP security response headers (HSTS, CSP, X-Frame-Options).
- Server banner / version fingerprinting suppression.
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

COLS_WAF_API = (
    ("vendor", "Detected or specified WAF / ADC / reverse-proxy vendor"),
    ("waf_score", "OWASP & PCI-DSS 4.0 Req 6.4.2 WAF/API security score (0-100)", "int"),
    ("waf_grade", "WAF/API security letter grade (A-F)"),
    ("pci_waf_ready", "Whether the WAF meets PCI-DSS 4.0 Req 6.4.2 active blocking baseline", "bool"),
    ("checks", "Per-control WAF & API security check outcomes", "list"),
    ("recommendations", "Prioritized WAF & API hardening actions", "list"),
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
    if "security bot-defense" in low or "asm policy" in low or "ltm virtual" in low:
        return "f5"
    if "secruleengine" in low or "owasp_crs" in low:
        return "modsecurity"
    if "limit_req_zone" in low or "server_tokens" in low:
        return "nginx"
    if "config waf profile" in low or "config waf signature" in low:
        return "fortigate"
    if "stick-table" in low or "http-request deny" in low:
        return "haproxy"
    return "generic"


def audit_waf_api_shield(config_text: str, *, vendor: str = "") -> dict[str, Any]:
    """Audit WAF, ADC & API gateway security posture against OWASP & PCI-DSS 4.0."""
    text = (config_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty WAF/reverse-proxy configuration text")
    v_used = _detect_vendor(text, vendor)
    low = text.lower()

    detect_only = bool(re.search(r"\b(?:secruleengine\s+detectiononly|enforcement-mode\s+transparent|mode\s+detect|action\s+log-only)\b", low))
    blocking_on = bool(re.search(r"\b(?:secruleengine\s+on|enforcement-mode\s+blocking|action\s+block|modsecurity\s+on|http-request\s+deny)\b", low)) and not detect_only
    owasp_rules = bool(re.search(r"\b(?:owasp|owasp_crs|crs|sql-injection|sqli|cross-site-scripting|xss|command-execution|signature-set)\b", low))
    api_schema = bool(re.search(r"\b(?:openapi|json-profile|api-security|limit_except|allowed-methods|content-type\s+application/json|jwt)\b", low))
    l7_rate_bot = bool(re.search(r"\b(?:bot-defense|limit_req_zone|limit_req\b|rate-limit|stick-table|http-request\s+track-sc|cc-limit)\b", low))
    sec_headers = bool(re.search(r"\b(?:strict-transport-security|content-security-policy|x-frame-options|x-content-type-options)\b", low))
    hide_banner = bool(re.search(r"\b(?:server_tokens\s+off|secserversignature|response-scrubbing|http-response\s+del-header\s+server)\b", low))

    checks: list[dict[str, Any]] = [
        {"check": "waf_blocking_mode_active", "status": "pass" if blocking_on else "fail", "detail": "WAF active blocking/enforcement mode enabled" if blocking_on else "WAF is in detect-only/transparent mode or blocking mode not enabled"},
        {"check": "owasp_top10_signatures", "status": "pass" if owasp_rules else "fail", "detail": "OWASP Core Rule Set / SQLi/XSS/RCE protections configured" if owasp_rules else "No OWASP CRS / SQLi/XSS signature ruleset detected"},
        {"check": "api_schema_method_enforcement", "status": "pass" if api_schema else "warn", "detail": "API schema / JSON / HTTP method allow-list enforcement configured" if api_schema else "API schema/JSON/method validation not explicitly detected"},
        {"check": "l7_bot_and_rate_limiting", "status": "pass" if l7_rate_bot else "fail", "detail": "L7 bot defense or per-IP request rate-limiting configured" if l7_rate_bot else "No L7 bot defense or HTTP request rate-limiting detected"},
        {"check": "security_response_headers", "status": "pass" if sec_headers else "warn", "detail": "HTTP security response headers (HSTS/CSP/XFO) enforced at edge" if sec_headers else "HSTS/CSP/X-Frame-Options security headers not enforced at WAF/proxy"},
        {"check": "server_banner_suppressed", "status": "pass" if hide_banner else "warn", "detail": "Server banner/version fingerprinting suppressed" if hide_banner else "Server banner suppression (e.g., server_tokens off) not detected"},
    ]

    penalty = 0
    recs: list[str] = []
    weights = {
        "waf_blocking_mode_active": (30, "Switch WAF from transparent/detection-only to active blocking mode (PCI-DSS 4.0 Req 6.4.2)."),
        "owasp_top10_signatures": (25, "Enable OWASP Core Rule Set (SQLi, XSS, RCE, LFI) inspection on all public virtual servers."),
        "api_schema_method_enforcement": (12, "Enforce OpenAPI/JSON schema validation and strict HTTP method allow-lists on API routes."),
        "l7_bot_and_rate_limiting": (18, "Enable L7 bot defense and per-IP request rate-limiting on login and API endpoints."),
        "security_response_headers": (10, "Inject Strict-Transport-Security, Content-Security-Policy, and X-Frame-Options at the edge."),
        "server_banner_suppressed": (5, "Suppress Server/X-Powered-By version headers to reduce automated fingerprinting."),
    }
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "vendor": v_used,
        "waf_score": score,
        "waf_grade": _grade(score),
        "pci_waf_ready": blocking_on and owasp_rules and l7_rate_bot and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_waf_api_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# OWASP & PCI-DSS 4.0 Req 6.4.2 WAF & API Security Audit",
        "",
        f"- **Vendor:** `{res['vendor']}` | **WAF/API Score:** **{res['waf_score']} / 100 ({res['waf_grade']})**",
        f"- **PCI-DSS 4.0 WAF Ready:** `{'YES' if res['pci_waf_ready'] else 'NO'}`",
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


@router.post("/api/v1/network/waf-api/audit")
async def api_network_waf_api_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_waf_api_shield(str(body.get("config_text") or ""), vendor=str(body.get("vendor") or ""))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/waf-api/audit.md")
async def ui_network_waf_api_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_waf_api_shield(str(form.get("config_text") or ""), vendor=str(form.get("vendor") or ""))
    audit(u, f"Exported OWASP/PCI WAF & API audit ({res['vendor']}, {res['waf_score']}/100)")
    return Response(
        render_waf_api_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-waf-api-audit.md"'},
    )

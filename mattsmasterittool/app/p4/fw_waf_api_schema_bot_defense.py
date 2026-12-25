"""Enterprise WAF, OpenAPI Schema Enforcement, GraphQL & Bot-Defense Security Auditor.

Audits F5 AWAF, Cloudflare WAF, AWS WAF, and Imperva/Akamai policies against
OWASP API Security Top 10 (2023) and PCI-DSS 4.0 Req 6.4.2:
- WAF-001 (critical): WAF running in transparent/count-only mode instead of blocking
- WAF-002 (high): Missing OpenAPI/JSON positive schema validation on API endpoints
- WAF-003 (high): Missing GraphQL depth/complexity limits & introspection disablement
- WAF-004 (medium): Missing automated bot-management & credential-stuffing rate limits
- WAF-005 (medium): Missing OWASP Core Rule Set (SQLi/XSS/SSRF/RCE) & sensitive-data masking
- WAF-006 (low): Missing SIEM WAF telemetry & blocked-request logging
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse


router = APIRouter()

COLS_WAF_API_BOT = [
    ("vendor_detected", "Detected WAF / WAAP platform", "text"),
    ("score", "WAF, API schema & bot-defense score (0-100)", "int"),
    ("waf_hardened", "True when score >= 85 with zero critical/high findings", "bool"),
    ("findings_total", "Total WAF / API / bot-defense findings", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
]

_SEV_PENALTY = {"critical": 30, "high": 20, "medium": 10, "low": 5}


def _detect_vendor(text: str, vendor: str = "auto") -> str:
    if vendor and vendor != "auto":
        return vendor
    low = text.lower()
    if "big-ip" in low or "asm" in low or "awaf" in low:
        return "f5_awaf"
    if "cloudflare" in low or "cf-waf" in low:
        return "cloudflare_waf"
    if "aws-waf" in low or "webacl" in low:
        return "aws_waf"
    if "imperva" in low or "akamai" in low:
        return "imperva_akamai"
    return "generic_waf"


def audit_waf_api_schema_bot_defense(text: str, vendor: str = "auto") -> dict[str, Any]:
    v = _detect_vendor(text, vendor)
    low = text.lower()
    findings: list[dict[str, Any]] = []

    if re.search(r"enforcement-mode\s+transparent|action\s+count|waf-mode\s+detect|blocking\s+disable", low):
        findings.append({
            "id": "WAF-001",
            "severity": "critical",
            "title": "WAF policy in transparent/detect-only mode instead of active blocking",
            "framework": "PCI-DSS 4.0 Req 6.4.2 / OWASP ASVS",
            "remediation": "Switch production WAF policies from transparent/count mode to active blocking mode.",
        })

    if not re.search(r"openapi|swagger|schema-validation|positive-security|api-schema", low):
        findings.append({
            "id": "WAF-002",
            "severity": "high",
            "title": "Positive OpenAPI/JSON schema validation not enforced on API routes",
            "framework": "OWASP API Top 10 (API3/API9)",
            "remediation": "Import OpenAPI specifications and enforce strict positive-security schema validation to block shadow/undocumented endpoints.",
        })

    if not re.search(r"graphql-depth|disable-introspection|introspection\s+false|query-complexity", low):
        findings.append({
            "id": "WAF-003",
            "severity": "high",
            "title": "GraphQL query depth/complexity limits or introspection disablement missing",
            "framework": "OWASP API4 Unrestricted Resource Consumption",
            "remediation": "Disable production GraphQL introspection and enforce maximum query depth and batching complexity limits.",
        })

    if not re.search(r"bot-defense|bot-management|credential-stuffing|rate-limit|challenge-action", low):
        findings.append({
            "id": "WAF-004",
            "severity": "medium",
            "title": "Automated bot management or credential-stuffing rate limiting not configured",
            "framework": "OWASP Automated Threats / NIST SC-5",
            "remediation": "Enable behavioral bot defense and per-IP/per-credential rate limits on login and API token endpoints.",
        })

    if not re.search(r"owasp-crs|sqli|xss|ssrf|data-guard|mask-credit-card|pii-mask", low):
        findings.append({
            "id": "WAF-005",
            "severity": "medium",
            "title": "OWASP CRS signatures or outbound PII/card data masking not enabled",
            "framework": "PCI-DSS 4.0 Req 6.4.2 / OWASP Top 10",
            "remediation": "Enable OWASP Core Rule Set signatures (SQLi/XSS/SSRF/RCE) and outbound response data masking.",
        })

    if not re.search(r"syslog|siem|waf-log|log-blocked|security-events", low):
        findings.append({
            "id": "WAF-006",
            "severity": "low",
            "title": "WAF security events not forwarded to SIEM",
            "framework": "NIST AU-6 / PCI-DSS 4.0 Req 10.2",
            "remediation": "Forward all WAF block, challenge, and schema-violation events to centralized SIEM.",
        })

    score = max(0, 100 - sum(_SEV_PENALTY[f["severity"]] for f in findings))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    return {
        "vendor_detected": v,
        "score": score,
        "waf_hardened": score >= 85 and crit == 0 and high == 0,
        "findings_total": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
    }


def render_waf_api_bot_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Enterprise WAF, OpenAPI Schema & Bot-Defense Audit",
        f"- **Platform:** `{res['vendor_detected']}`",
        f"- **Score:** `{res['score']}/100` (Hardened: `{res['waf_hardened']}`)",
        f"- **Findings:** `{res['findings_total']}` (Critical: `{res['critical_count']}`, High: `{res['high_count']}`)",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']} (*{f['framework']}*): {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/waf-api-schema-bot-defense/audit")
async def api_audit_waf_api_bot(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_waf_api_schema_bot_defense(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return JSONResponse(res)


@router.post("/network/waf-api-schema-bot-defense/audit.md")
async def ui_audit_waf_api_bot_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_waf_api_schema_bot_defense(str(body.get("config_text", "")), str(body.get("vendor", "auto")))
    return PlainTextResponse(render_waf_api_bot_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

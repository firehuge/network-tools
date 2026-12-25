"""CDN Cache-Poisoning, Request-Smuggling & Origin-Shield Hardening Auditor.

Evaluates public CDN distributions for stripped unkeyed spoofable headers,
HTTP/1.1+HTTP/2 request-smuggling normalization, pinned Origin Shield mTLS,
strict no-store rules on authenticated responses, and SIEM cache-deception alerts.
Aligned with OWASP Web Cache Poisoning, NIST SP 800-53 SC-7, and PCI-DSS v4.0.1.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CDN_CACHE = [
    ("cdn_distribution", "Public CDN distribution or edge hostname", "text"),
    ("cdn_vendor", "Vendor (Cloudflare, Akamai, Fastly, AWS CloudFront)", "text"),
    ("unkeyed_headers_stripped", "Spoofable unkeyed headers (X-Forwarded-Host, X-Original-URL) stripped", "bool"),
    ("http_smuggling_normalized", "Strict HTTP/1.1 & HTTP/2 header normalization blocks request smuggling", "bool"),
    ("origin_shield_mtls_pinned", "Origin firewall locked strictly to CDN Origin Shield IPs + mTLS", "bool"),
    ("auth_responses_no_store", "Authenticated and PII paths enforce Cache-Control private, no-store", "bool"),
    ("cache_deception_alerts_siem", "Web cache deception / poisoning anomaly blocks streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified CDN cache-poisoning & origin-shield findings", "text"),
]

_DEMO_CDN_CACHE = [
    {
        "cdn_distribution": "app-prod-cloudfront-origin-shield",
        "cdn_vendor": "AWS CloudFront + WAF + Origin Shield",
        "unkeyed_headers_stripped": True,
        "http_smuggling_normalized": True,
        "origin_shield_mtls_pinned": True,
        "auth_responses_no_store": True,
        "cache_deception_alerts_siem": True,
    },
    {
        "cdn_distribution": "legacy-portal-cdn-wildcard-cache",
        "cdn_vendor": "Legacy CDN Default Policy",
        "unkeyed_headers_stripped": False,
        "http_smuggling_normalized": False,
        "origin_shield_mtls_pinned": False,
        "auth_responses_no_store": False,
        "cache_deception_alerts_siem": False,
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


def audit_cdn_cache_poisoning(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CDN_CACHE
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("unkeyed_headers_stripped", False):
            risk += 25
            notes.append("Unkeyed X-Forwarded-Host/X-Original-URL headers reach origin (cache poisoning)")
        if not item.get("http_smuggling_normalized", False):
            risk += 20
            notes.append("Edge lacks strict HTTP/1.1+HTTP/2 smuggling normalization")
        if not item.get("origin_shield_mtls_pinned", False):
            risk += 20
            notes.append("Origin server not pinned to CDN Origin Shield IPs and mTLS")
        if not item.get("auth_responses_no_store", False):
            risk += 20
            notes.append("Authenticated endpoints lack Cache-Control no-store (cache deception risk)")
        if not item.get("cache_deception_alerts_siem", False):
            risk += 15
            notes.append("CDN cache-poisoning and deception blocks not logged to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cdn_distribution": str(item.get("cdn_distribution", "unknown")),
            "cdn_vendor": str(item.get("cdn_vendor", "unknown")),
            "unkeyed_headers_stripped": bool(item.get("unkeyed_headers_stripped", False)),
            "http_smuggling_normalized": bool(item.get("http_smuggling_normalized", False)),
            "origin_shield_mtls_pinned": bool(item.get("origin_shield_mtls_pinned", False)),
            "auth_responses_no_store": bool(item.get("auth_responses_no_store", False)),
            "cache_deception_alerts_siem": bool(item.get("cache_deception_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cloud_cdn_waf_cache_poisoning_origin_shield_auditor",
        "standards": ["OWASP Cache Poisoning", "NIST SP 800-53 SC-7", "PCI-DSS v4.0.1"],
        "total_distributions": len(results),
        "critical_distributions": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# CDN Cache-Poisoning, Request-Smuggling & Origin-Shield Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Distributions Audited:** {report['total_distributions']} ({report['critical_distributions']} critical)",
        "",
        "| Distribution | Vendor | Strip Hdrs | Norm H2 | Shield mTLS | No-Store | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cdn_distribution']} | {r['cdn_vendor']} | "
            f"{'Yes' if r['unkeyed_headers_stripped'] else 'No'} | "
            f"{'Yes' if r['http_smuggling_normalized'] else 'No'} | "
            f"{'Yes' if r['origin_shield_mtls_pinned'] else 'No'} | "
            f"{'Yes' if r['auth_responses_no_store'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cdn-cache-poisoning-origin-shield/audit")
async def api_audit_cdn_cache(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cdn_cache_poisoning(body.get("items"))


@router.post("/network/cdn-cache-poisoning-origin-shield.md", response_class=PlainTextResponse)
async def md_audit_cdn_cache(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cdn_cache_poisoning(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

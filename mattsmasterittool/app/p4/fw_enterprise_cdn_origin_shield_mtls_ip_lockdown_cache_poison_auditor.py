"""Enterprise CDN Origin-Shield mTLS, Direct-Origin IP Lockdown & Cache-Poisoning Auditor.

Evaluates CDN-fronted enterprise apps (Cloudflare, Akamai, Fastly, AWS
CloudFront) for origin-firewall IP allowlisting + Authenticated Origin Pulls
(mTLS) blocking direct-to-origin WAF bypasses, cache-key header normalization
preventing cache poisoning, Web Cache Deception guards, and SIEM probe alerts.
Aligned with OWASP Web Cache Poisoning / Deception and NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CDN_ORIGIN = [
    ("cdn_property", "Enterprise CDN-fronted web property or API origin tier", "text"),
    ("cdn_provider", "CDN Provider (Cloudflare Enterprise, Akamai, Fastly, AWS CloudFront)", "text"),
    ("origin_fw_ip_and_mtls_locked", "Origin firewall drops non-CDN IPs AND requires CDN Authenticated Origin Pull mTLS", "bool"),
    ("unkeyed_header_cache_poison_blk", "Strict cache-key normalization strips unkeyed X-Forwarded-Host/X-Original-URL", "bool"),
    ("web_cache_deception_guarded", "Authenticated/dynamic routes enforce Cache-Control: private, no-store (no WCD)", "bool"),
    ("origin_shield_collapse_enabled", "Origin Shield / tiered caching absorbs traffic spikes before reaching origin", "bool"),
    ("direct_origin_probe_siem", "Blocked direct-to-origin IP probes and cache-poison anomalies alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified CDN origin lockdown, mTLS & cache-poisoning findings", "text"),
]

_DEMO_CDN = [
    {
        "cdn_property": "portal.example.org-cloudflare-mtls",
        "cdn_provider": "Cloudflare Enterprise (Authenticated Origin Pull mTLS + Origin Shield)",
        "origin_fw_ip_and_mtls_locked": True,
        "unkeyed_header_cache_poison_blk": True,
        "web_cache_deception_guarded": True,
        "origin_shield_collapse_enabled": True,
        "direct_origin_probe_siem": True,
    },
    {
        "cdn_property": "direct-origin-exposed-app",
        "cdn_provider": "CDN Without Origin IP Lock (Direct WAF Bypass / Unkeyed Host Header)",
        "origin_fw_ip_and_mtls_locked": False,
        "unkeyed_header_cache_poison_blk": False,
        "web_cache_deception_guarded": False,
        "origin_shield_collapse_enabled": False,
        "direct_origin_probe_siem": False,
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


def audit_cdn_origin_mtls_poison(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CDN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("origin_fw_ip_and_mtls_locked", False):
            risk += 35
            notes.append("Origin IP reachable directly without CDN IP allowlist + mTLS (full WAF/DDoS bypass)")
        if not item.get("unkeyed_header_cache_poison_blk", False):
            risk += 25
            notes.append("Unkeyed forwarding headers expose CDN edge cache to stored XSS/redirect poisoning")
        if not item.get("web_cache_deception_guarded", False):
            risk += 20
            notes.append("Missing no-store/extension checks risk Web Cache Deception leaking user sessions")
        if not item.get("origin_shield_collapse_enabled", False):
            risk += 10
            notes.append("No Origin Shield tiering exposes backend servers to cache-bust flood exhaustion")
        if not item.get("direct_origin_probe_siem", False):
            risk += 10
            notes.append("Direct-to-origin WAF bypass probes not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cdn_property": str(item.get("cdn_property", "unknown")),
            "cdn_provider": str(item.get("cdn_provider", "unknown")),
            "origin_fw_ip_and_mtls_locked": bool(item.get("origin_fw_ip_and_mtls_locked", False)),
            "unkeyed_header_cache_poison_blk": bool(item.get("unkeyed_header_cache_poison_blk", False)),
            "web_cache_deception_guarded": bool(item.get("web_cache_deception_guarded", False)),
            "origin_shield_collapse_enabled": bool(item.get("origin_shield_collapse_enabled", False)),
            "direct_origin_probe_siem": bool(item.get("direct_origin_probe_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_cdn_origin_shield_mtls_ip_lockdown_cache_poison_auditor",
        "standards": ["OWASP Web Cache Poisoning/Deception", "NIST SP 800-53 SC-7"],
        "total_properties": len(results),
        "critical_properties": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise CDN Origin-Shield mTLS, Direct-Origin IP Lockdown & Cache-Poisoning Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **CDN Properties Audited:** {report['total_properties']} ({report['critical_properties']} critical)",
        "",
        "| CDN Property | Provider | Origin mTLS | Poison Blk | WCD Guard | Shield | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cdn_property']} | {r['cdn_provider']} | "
            f"{'Yes' if r['origin_fw_ip_and_mtls_locked'] else 'No'} | "
            f"{'Yes' if r['unkeyed_header_cache_poison_blk'] else 'No'} | "
            f"{'Yes' if r['web_cache_deception_guarded'] else 'No'} | "
            f"{'Yes' if r['origin_shield_collapse_enabled'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cdn-origin-mtls-lock-poison/audit")
async def api_audit_cdn_origin(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cdn_origin_mtls_poison(body.get("items"))


@router.post("/network/cdn-origin-mtls-lock-poison.md", response_class=PlainTextResponse)
async def md_audit_cdn_origin(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cdn_origin_mtls_poison(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

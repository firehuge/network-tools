"""Enterprise CDN & Edge WAF (Cloudflare / Akamai / Fastly) Origin mTLS Auditor.

Evaluates public CDN/WAF edges for Authenticated Origin Pulls (mTLS client cert
pinned between CDN edge and origin ADC/firewall), unkeyed-header normalization
& cache-control policies defeating web cache poisoning/deception, OWASP CRS /
managed WAF rules in active block mode with <4h zero-day virtual patching,
TLS 1.3 + HSTS preload, and SIEM WAF-block-spike/cache-poisoning alerting.
Aligned with OWASP Web Security Testing Guide & NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CDN_WAF = [
    ("cdn_edge_property", "Enterprise CDN / Edge WAF public application property", "text"),
    ("cdn_waf_stack", "CDN/WAF Stack (Cloudflare Enterprise, Akamai App & API, Fastly Next-Gen WAF, CloudFront)", "text"),
    ("authenticated_origin_pull_mtls", "Authenticated Origin Pulls (mTLS client cert) & origin firewall ACLs block WAF bypass", "bool"),
    ("waf_owasp_block_mode_vpatch", "Managed OWASP WAF ruleset enforced in active Block mode with <4h zero-day virtual patch SLA", "bool"),
    ("cache_poison_deception_guard", "Unkeyed X-Forwarded headers stripped & authenticated/API routes enforce Cache-Control: no-store", "bool"),
    ("tls13_hsts_preload_modern", "TLS 1.3/1.2 modern ciphers + HSTS preload enforced on 100% of public hostnames", "bool"),
    ("waf_spike_origin_bypass_siem", "Edge WAF block spikes, cache-poisoning probes & origin-bypass attempts stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified CDN/Edge WAF origin mTLS & cache-poisoning findings", "text"),
]

_DEMO_CDN = [
    {
        "cdn_edge_property": "prod-portal-cloudflare-mtls-waf-block",
        "cdn_waf_stack": "Cloudflare Enterprise (mTLS Origin Pull + OWASP Block Mode + Cache Guard + HSTS Preload)",
        "authenticated_origin_pull_mtls": True,
        "waf_owasp_block_mode_vpatch": True,
        "cache_poison_deception_guard": True,
        "tls13_hsts_preload_modern": True,
        "waf_spike_origin_bypass_siem": True,
    },
    {
        "cdn_edge_property": "legacy-log-only-waf-direct-origin-open",
        "cdn_waf_stack": "CDN Log-Only WAF (Direct Origin IP Open / Unkeyed Headers Cached / No HSTS)",
        "authenticated_origin_pull_mtls": False,
        "waf_owasp_block_mode_vpatch": False,
        "cache_poison_deception_guard": False,
        "tls13_hsts_preload_modern": False,
        "waf_spike_origin_bypass_siem": False,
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


def audit_cdn_edge_waf_origin_mtls_cache(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CDN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("authenticated_origin_pull_mtls", False):
            risk += 30
            notes.append("Origins accepting direct internet traffic without CDN mTLS let attackers bypass the WAF completely")
        if not item.get("waf_owasp_block_mode_vpatch", False):
            risk += 25
            notes.append("Log-only edge WAF alerts after SQLi/RCE exploitation has already compromised the origin app")
        if not item.get("cache_poison_deception_guard", False):
            risk += 20
            notes.append("Unkeyed header caching & loose dynamic-route cache rules enable web cache poisoning & token theft")
        if not item.get("tls13_hsts_preload_modern", False):
            risk += 15
            notes.append("Missing HSTS preload & legacy TLS ciphers expose user sessions to SSL-stripping downgrades")
        if not item.get("waf_spike_origin_bypass_siem", False):
            risk += 10
            notes.append("Edge WAF attack spikes and direct-to-origin probes not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cdn_edge_property": str(item.get("cdn_edge_property", "unknown")),
            "cdn_waf_stack": str(item.get("cdn_waf_stack", "unknown")),
            "authenticated_origin_pull_mtls": bool(item.get("authenticated_origin_pull_mtls", False)),
            "waf_owasp_block_mode_vpatch": bool(item.get("waf_owasp_block_mode_vpatch", False)),
            "cache_poison_deception_guard": bool(item.get("cache_poison_deception_guard", False)),
            "tls13_hsts_preload_modern": bool(item.get("tls13_hsts_preload_modern", False)),
            "waf_spike_origin_bypass_siem": bool(item.get("waf_spike_origin_bypass_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_cdn_edge_waf_origin_shield_mtls_cache_poisoning_auditor",
        "standards": ["OWASP Web Security Testing Guide", "NIST SP 800-53 SC-7"],
        "total_properties": len(results),
        "critical_properties": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise CDN & Edge WAF Origin mTLS & Cache-Poisoning Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **CDN Properties Audited:** {report['total_properties']} ({report['critical_properties']} critical)",
        "",
        "| CDN Property | Stack | Origin mTLS | WAF Block | Cache Guard | TLS1.3/HSTS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cdn_edge_property']} | {r['cdn_waf_stack']} | "
            f"{'Yes' if r['authenticated_origin_pull_mtls'] else 'No'} | "
            f"{'Yes' if r['waf_owasp_block_mode_vpatch'] else 'No'} | "
            f"{'Yes' if r['cache_poison_deception_guard'] else 'No'} | "
            f"{'Yes' if r['tls13_hsts_preload_modern'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cdn-edge-waf-origin-mtls-cache-sec/audit")
async def api_audit_cdn_waf(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cdn_edge_waf_origin_mtls_cache(body.get("items"))


@router.post("/network/cdn-edge-waf-origin-mtls-cache-sec.md", response_class=PlainTextResponse)
async def md_audit_cdn_waf(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cdn_edge_waf_origin_mtls_cache(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

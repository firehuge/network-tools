"""CDN Edge, Origin-Shield IP Lock, Bot Management & Layer-7 DDoS Auditor.

Evaluates Cloudflare, Akamai, CloudFront, and Fastly edge distributions against
OWASP Automated Threats and PCI-DSS 4.0 Req 6.4.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CDN_EDGE = [
    ("distribution_id", "CDN distribution or zone identifier", "text"),
    ("provider", "CDN provider (Cloudflare/Akamai/CloudFront/Fastly)", "text"),
    ("origin_ip_locked_to_cdn", "Origin firewall blocks direct internet bypass outside CDN IPs", "bool"),
    ("origin_mtls_enforced", "Authenticated Origin Pull / mTLS enforced between CDN and origin", "bool"),
    ("bot_rate_limit_enabled", "Automated bot management & credential-stuffing rate limits active", "bool"),
    ("l7_waf_blocking_mode", "Edge L7 WAF managed ruleset active in blocking mode", "bool"),
    ("score", "CDN edge security score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified CDN edge gaps", "list"),
]

_SAMPLE_CDNS: list[dict[str, Any]] = [
    {
        "distribution_id": "cdn-portal-prod-01",
        "provider": "Cloudflare",
        "origin_ip_locked_to_cdn": True,
        "origin_mtls_enforced": True,
        "bot_rate_limit_enabled": True,
        "l7_waf_blocking_mode": True,
    },
    {
        "distribution_id": "cdn-docs-public-02",
        "provider": "CloudFront",
        "origin_ip_locked_to_cdn": True,
        "origin_mtls_enforced": False,
        "bot_rate_limit_enabled": False,
        "l7_waf_blocking_mode": True,
    },
    {
        "distribution_id": "cdn-legacy-app-03",
        "provider": "Akamai",
        "origin_ip_locked_to_cdn": False,
        "origin_mtls_enforced": False,
        "bot_rate_limit_enabled": False,
        "l7_waf_blocking_mode": False,
    },
]


def audit_cdn_edge(distributions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = distributions if isinstance(distributions, list) and distributions else _SAMPLE_CDNS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, d in enumerate(items):
        did = str(d.get("distribution_id") or f"cdn-{idx + 1}")
        prov = str(d.get("provider") or "unknown")
        origin_lock = bool(d.get("origin_ip_locked_to_cdn", False))
        origin_mtls = bool(d.get("origin_mtls_enforced", False))
        bot_rl = bool(d.get("bot_rate_limit_enabled", False))
        waf_blk = bool(d.get("l7_waf_blocking_mode", False))

        score = 100
        findings: list[str] = []

        if not origin_lock:
            score -= 35
            findings.append("Origin server reachable directly from internet (attackers can bypass CDN WAF/DDoS)")
        if not origin_mtls:
            score -= 20
            findings.append("Origin pull lacks mTLS authentication between CDN edge and origin")
        if not bot_rl:
            score -= 20
            findings.append("Bot mitigation & credential-stuffing rate limiting disabled on edge")
        if not waf_blk:
            score -= 25
            findings.append("Edge L7 WAF not in blocking mode (PCI-DSS 4.0 Req 6.4 gap)")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "distribution_id": did,
                "provider": prov,
                "origin_ip_locked_to_cdn": origin_lock,
                "origin_mtls_enforced": origin_mtls,
                "bot_rate_limit_enabled": bot_rl,
                "l7_waf_blocking_mode": waf_blk,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "OWASP Automated Threats / PCI-DSS 4.0 Req 6.4",
        "distributions_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_cdn_edge_md(report: dict[str, Any]) -> str:
    lines = [
        "# CDN Edge, Origin-Shield IP Lock & Bot Management Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Distribution | Provider | Origin Locked | Origin mTLS | Bot/Rate-Limit | L7 WAF Block | Score | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['distribution_id']} | {r['provider']} | {r['origin_ip_locked_to_cdn']} | "
            f"{r['origin_mtls_enforced']} | {r['bot_rate_limit_enabled']} | {r['l7_waf_blocking_mode']} | "
            f"{r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cdn-edge-bot-ddos-waf/audit")
async def api_audit_cdn_edge(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_cdn_edge(body.get("distributions")))


@router.post("/network/cdn-edge-bot-ddos-waf/audit.md")
async def ui_audit_cdn_edge_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_cdn_edge_md(audit_cdn_edge(body.get("distributions"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

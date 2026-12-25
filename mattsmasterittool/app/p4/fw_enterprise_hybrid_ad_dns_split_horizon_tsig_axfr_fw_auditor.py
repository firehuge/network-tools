"""Hybrid-Cloud Split-Horizon AD DNS & Zone-Transfer (AXFR/IXFR TSIG) Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HYBRID_AD_DNS_TSIG_AXFR_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['RFC 8945 (TSIG)', 'RFC 3645 (GSS-TSIG)', 'NIST SP 800-81-2', 'CISA SCuBA DNS']

_CHECKS = [('axfr_ixfr_blocked_untrusted', 'TCP/53 AXFR and IXFR zone transfers blocked from non-secondary resolvers', 'CRITICAL', 25, 'Deny TCP/53 AXFR/IXFR at perimeter and east-west firewalls except between explicitly authorized primary/secondary DNS peers.'), ('tsig_hmac_sha256_enforced', 'Zone transfers authenticated with HMAC-SHA256+ TSIG (no MD5/SHA1 or unsigned transfers)', 'CRITICAL', 25, 'Require RFC 8945 HMAC-SHA256 or stronger TSIG keys for all AXFR/IXFR replications and retire legacy HMAC-MD5 keys.'), ('ad_gss_tsig_secure_updates', 'Active Directory dynamic DNS updates restricted to Kerberos GSS-TSIG secure-only', 'HIGH', 20, 'Set AD-integrated DNS zones to Secure-Only dynamic updates (GSS-TSIG) and block unauthenticated RFC 2136 updates.'), ('split_horizon_leak_prevented', 'Internal private zones blocked from leaking to public recursive forwarders', 'HIGH', 15, 'Pin conditional forwarding for internal domains to private Route53/Azure Private DNS Resolver endpoints with split-horizon ACLs.'), ('dns_scavenging_and_rpz_active', 'Stale record scavenging and Response Policy Zone (RPZ) logging enabled', 'MEDIUM', 15, 'Enable automated DNS scavenging to prevent dangling-record takeovers and forward RPZ hits to the SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'corp-internal.example.org', 'platform': 'ad-route53-resolver', 'cidr': '192.0.2.53/32', 'axfr_ixfr_blocked_untrusted': True, 'tsig_hmac_sha256_enforced': True, 'ad_gss_tsig_secure_updates': True, 'split_horizon_leak_prevented': True, 'dns_scavenging_and_rpz_active': True},
]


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


def evaluate_targets(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Evaluate target posture against enterprise firewall/network security controls."""
    records = items if isinstance(items, list) and len(items) > 0 else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_score = 0
    total_crit = 0
    total_high = 0

    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        score = 100
        findings: list[dict[str, Any]] = []
        crit_cnt = 0
        high_cnt = 0

        for field, desc, severity, weight, remediation in _CHECKS:
            passed = bool(item.get(field, False))
            if not passed:
                score = max(0, score - weight)
                if severity == "CRITICAL":
                    crit_cnt += 1
                elif severity == "HIGH":
                    high_cnt += 1
                findings.append({
                    "control": field,
                    "severity": severity,
                    "weight": weight,
                    "description": desc,
                    "remediation": remediation,
                })

        status = "PASS" if score >= 85 and crit_cnt == 0 else ("WARN" if score >= 65 and crit_cnt == 0 else "FAIL")
        total_score += score
        total_crit += crit_cnt
        total_high += high_cnt
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit_cnt,
            "high_findings": high_cnt,
            "findings": findings,
        })

    avg_score = round(total_score / max(1, len(rows)))
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "auditor": "Hybrid AD DNS TSIG/AXFR Guard",
        "title": "Hybrid-Cloud Split-Horizon AD DNS & Zone-Transfer (AXFR/IXFR TSIG) Firewall Auditor",
        "standards": _STANDARDS,
        "evaluated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_count": len(rows),
        "average_score": avg_score,
        "overall_grade": _grade(avg_score),
        "overall_status": overall_status,
        "critical_findings": total_crit,
        "high_findings": total_high,
        "rows": rows,
    }


def render_markdown(report: dict[str, Any]) -> str:
    """Render audit report as Markdown."""
    lines = [
        f"# {report['title']}",
        "",
        f"- **Overall Score:** {report['average_score']}/100 ({report['overall_grade']}) — **{report['overall_status']}**",
        f"- **Targets Evaluated:** {report['target_count']} | **Critical:** {report['critical_findings']} | **High:** {report['high_findings']}",
        f"- **Standards:** {', '.join(report['standards'])}",
        "",
        "| Target | Platform | CIDR | Score | Grade | Status | Critical | High |",
        "| --- | --- | --- | ---: | :---: | :---: | ---: | ---: |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['target_name']} | {r['platform']} | `{r['cidr']}` | {r['score']} | {r['grade']} | {r['status']} | {r['critical_findings']} | {r['high_findings']} |"
        )
    for r in report["rows"]:
        if r["findings"]:
            lines.append("")
            lines.append(f"## Findings: {r['target_name']}")
            for f in r["findings"]:
                lines.append(f"- **[{f['severity']}]** `{f['control']}`: {f['description']} — *Remediation:* {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/hybrid-ad-dns-tsig-axfr-fw-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("dns_zones") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/hybrid-ad-dns-tsig-axfr-fw-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

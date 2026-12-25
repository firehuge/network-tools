"""Enterprise DHCPv6 Prefix-Delegation (RFC 8415) & ND-Proxy / SLAAC Rogue-Prefix Guard Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_DHCPV6_PD_NDP_PROXY_SLAAC_SEC = [
    ("target_name", "Audited target identifier", "text"),
    ("platform", "Target platform or technology", "text"),
    ("cidr", "RFC 5737 / RFC 3849 network CIDR scope", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Letter grade A-F", "text"),
    ("status", "PASS / WARN / FAIL compliance state", "text"),
    ("critical_findings", "Count of CRITICAL findings", "int"),
    ("high_findings", "Count of HIGH findings", "int"),
    ("findings", "Detailed failed control findings", "list"),
]

_STANDARDS = ['RFC 8415 (DHCPv6)', 'RFC 7610 (DHCPv6-Shield)', 'RFC 6105 (RA-Guard)', 'RFC 6583 (NDP DoS)']

_CHECKS = [('dhcpv6_shield_and_pd_prefix_bounds_locked', 'Access switches enforce RFC 7610 DHCPv6-Shield and requesting routers bound DHCPv6-PD leases to authorized /56-/60 prefixes', 'CRITICAL', 25, 'Enable DHCPv6-Guard on all non-server switch ports and enforce strict prefix-length/range validation on DHCPv6-PD edge relays.'), ('ra_guard_and_slaac_rogue_prefix_blocked', 'Layer-2 switches enforce RFC 6105/7113 RA-Guard with extension-header inspection so rogue hosts cannot inject SLAAC prefixes', 'CRITICAL', 25, 'Deploy hardware RA-Guard (blocking fragmented/extension-header bypasses) on every campus and data-center access port.'), ('ndp_cache_exhaustion_rfc6583_protected', 'IPv6 gateways enforce RFC 6583 NDP neighbor-cache limits, glean rate-limiting, and DAD-proxy to resist /64 scan exhaustion', 'HIGH', 20, 'Configure per-interface IPv6 neighbor-table caps, unresolved-NS rate limits, and destination-prefix route filtering on edge routers.'), ('ndp_proxy_strict_host_route_acl_scoped', 'ND-Proxy (RFC 4389) is disabled by default or strictly scoped to verified host-route bindings with zero wildcard proxying', 'HIGH', 15, 'Disable blanket ND-Proxy on enterprise VLANs and bind any required proxy entries strictly to authenticated workload prefixes.'), ('rogue_ra_dhcpv6_and_ndp_flood_siem_logs', 'RA-Guard drops, DHCPv6-Shield violations, and NDP cache high-water alarms forward in real time to central SIEM', 'MEDIUM', 15, 'Stream IPv6 First-Hop Security (RA-Guard/DHCPv6-Guard) and NDP table exhaustion alerts to SOC/SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'campus-ipv6-dhcpv6pd-ndp-01', 'platform': 'iosxe-arista-panos-ipv6-fhs', 'cidr': '2001:db8:48::/48', 'dhcpv6_shield_and_pd_prefix_bounds_locked': True, 'ra_guard_and_slaac_rogue_prefix_blocked': True, 'ndp_cache_exhaustion_rfc6583_protected': True, 'ndp_proxy_strict_host_route_acl_scoped': True, 'rogue_ra_dhcpv6_and_ndp_flood_siem_logs': True},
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
    """Evaluate target posture against security controls."""
    records = items if isinstance(items, list) and items else _DEFAULT_ITEMS
    rows: list[dict[str, Any]] = []
    total_crit = 0
    total_high = 0
    for idx, raw in enumerate(records, start=1):
        item = raw if isinstance(raw, dict) else {}
        name = str(item.get("name") or item.get("target_name") or f"target-{idx}")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.0/24")
        score = 100
        crit = 0
        high = 0
        findings: list[dict[str, Any]] = []
        for key, desc, sev, penalty, rem in _CHECKS:
            passed = bool(item.get(key, False))
            if not passed:
                score = max(0, score - penalty)
                if sev == "CRITICAL":
                    crit += 1
                elif sev == "HIGH":
                    high += 1
                findings.append({
                    "control": key,
                    "severity": sev,
                    "description": desc,
                    "penalty": penalty,
                    "remediation": rem,
                })
        status = "PASS" if score >= 85 and crit == 0 else ("WARN" if score >= 65 and crit == 0 else "FAIL")
        total_crit += crit
        total_high += high
        rows.append({
            "target_name": name,
            "platform": platform,
            "cidr": cidr,
            "score": score,
            "grade": _grade(score),
            "status": status,
            "critical_findings": crit,
            "high_findings": high,
            "findings": findings,
        })
    avg_score = round(sum(r["score"] for r in rows) / len(rows)) if rows else 0
    overall_status = "PASS" if avg_score >= 85 and total_crit == 0 else ("WARN" if avg_score >= 65 and total_crit == 0 else "FAIL")
    return {
        "title": 'Enterprise DHCPv6 Prefix-Delegation (RFC 8415) & ND-Proxy / SLAAC Rogue-Prefix Guard Auditor',
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "standards": list(_STANDARDS),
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


@router.post("/api/v1/network/dhcpv6-pd-ndp-proxy-slaac-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("ipv6_gateways") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/dhcpv6-pd-ndp-proxy-slaac-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

"""Enterprise BGP Route Target Constraint (RFC 4684 RTC) & Route-Reflector Tenant Isolation Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_BGP_RTC_RFC4684_CONSTRAINT_SEC = [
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

_STANDARDS = ['RFC 4684 (BGP RTC)', 'RFC 4364 (MPLS VPN)', 'RFC 7947 (IXP/RR)', 'NIST SP 800-53 AC-4']

_CHECKS = [('rtc_afi1_safi132_enabled_on_rr_and_pe', 'Route Reflectors and PEs negotiate BGP Route Target Constraint (AFI 1 / SAFI 132) so PEs receive only VPN routes matching active VRFs', 'CRITICAL', 25, 'Enable BGP RTC (rtfilter/route-target address-family) between all VPNv4/VPNv6/EVPN Route Reflectors and PE routers.'), ('default_rt_wildcard_restricted_to_rr_only', 'Default RT wildcard advertisements (0:0:0/0) are strictly restricted to designated Route Reflectors and denied from PE/ASBR peers', 'CRITICAL', 25, 'Filter inbound default RT-filter routes from PEs and Inter-AS Option-B ASBRs so compromised edge nodes cannot pull full tenant VPN tables.'), ('inter_as_option_b_rt_allowlist_pinned', 'Inter-AS Option-B/C ASBRs enforce explicit inbound/outbound Route-Target allow-lists rather than retain-route-target-all', 'HIGH', 20, 'Replace retain-route-target-all on Inter-AS ASBRs with explicit per-partner RT extended-community allow-lists.'), ('rr_bgp_tcp_ao_auth_and_rtc_max_prefix', 'Route-Reflector iBGP sessions enforce TCP-AO/MD5 authentication and per-client RTC prefix ceilings to prevent RR memory exhaustion', 'HIGH', 15, 'Configure cryptographic iBGP auth and rtfilter max-prefix caps on every RR client session.'), ('unauthorized_rt_request_siem_alerts', 'Rejected RT-Constraint subscriptions, unexpected wildcard RT requests, and VPN RIB spikes stream alerts to central SIEM', 'MEDIUM', 15, 'Stream BGP rtfilter policy-denial events and per-VRF RIB growth anomalies to NOC/SIEM for tenant-isolation assurance.')]

_DEFAULT_ITEMS = [
    {'name': 'core-bgp-rr-rtc-cluster-01', 'platform': 'iosxr-junos-frr-bgp-rr', 'cidr': '192.0.2.244/32', 'rtc_afi1_safi132_enabled_on_rr_and_pe': True, 'default_rt_wildcard_restricted_to_rr_only': True, 'inter_as_option_b_rt_allowlist_pinned': True, 'rr_bgp_tcp_ao_auth_and_rtc_max_prefix': True, 'unauthorized_rt_request_siem_alerts': True},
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
        "title": 'Enterprise BGP Route Target Constraint (RFC 4684 RTC) & Route-Reflector Tenant Isolation Auditor',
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


@router.post("/api/v1/network/bgp-rtc-route-target-constraint-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("rr_clusters") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/bgp-rtc-route-target-constraint-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

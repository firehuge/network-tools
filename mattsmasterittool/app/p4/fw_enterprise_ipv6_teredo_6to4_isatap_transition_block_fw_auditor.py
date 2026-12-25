"""Enterprise Legacy IPv6 Transition Tunnel Block (Teredo / 6to4 RFC 3056 / ISATAP Bypass-Prevention) Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_IPV6_TEREDO_6TO4_ISATAP_BLOCK_SEC = [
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

_STANDARDS = ['RFC 7526 (Deprecate 6to4)', 'RFC 4380 (Teredo)', 'RFC 5214 (ISATAP)', 'CISA IPv6 Hardening']

_CHECKS = [('ip_proto41_6in4_6to4_isatap_dropped_at_edge', 'Perimeter firewalls explicitly drop IP Protocol 41 (6in4, 6to4, ISATAP) to prevent uninspected IPv6-in-IPv4 firewall bypass', 'CRITICAL', 25, 'Add explicit deny-and-log rules for IP Protocol 41 across all perimeter and internal zone firewalls.'), ('teredo_udp3544_and_2001_0000_blocked', 'Edge NGFWs block Teredo (UDP/3544 + App-ID) and drop 2001:0000::/32 and 2002::/16 legacy transition prefixes', 'CRITICAL', 25, 'Block Teredo UDP/3544 and application signatures at perimeter firewalls and null-route deprecated 2002::/16 and 2001:0000::/32 ranges.'), ('internal_dns_isatap_wpad_blocked', 'Internal authoritative DNS zones block/sinkhole ISATAP host records so endpoints never auto-build unmonitored IPv6-in-IPv4 tunnels', 'HIGH', 20, 'Enable DNS Global Query Block List for ISATAP/WPAD and disable Teredo/6to4/ISATAP adapters via endpoint GPO/MDM baselines.'), ('dual_stack_ipv6_policy_parity_enforced', 'Native IPv6 firewall zones enforce full L7 App-ID, IPS, and egress-filtering parity with IPv4 policies', 'HIGH', 15, 'Audit IPv6 security rulesets alongside IPv4 to ensure native IPv6 deployment never creates weaker security posture.'), ('proto41_and_teredo_evasion_siem_alerts', 'Blocked IP Protocol 41, Teredo UDP/3544, and 6to4 relay attempts trigger SOC evasion alerts in central SIEM', 'MEDIUM', 15, 'Forward Protocol-41 and Teredo firewall deny logs to SIEM to flag misconfigured hosts or C2 tunneling attempts.')]

_DEFAULT_ITEMS = [
    {'name': 'perimeter-ngfw-ipv6-tunnel-guard-01', 'platform': 'panos-fortios-pfsense-ipv6-edge', 'cidr': '203.0.113.233/32', 'ip_proto41_6in4_6to4_isatap_dropped_at_edge': True, 'teredo_udp3544_and_2001_0000_blocked': True, 'internal_dns_isatap_wpad_blocked': True, 'dual_stack_ipv6_policy_parity_enforced': True, 'proto41_and_teredo_evasion_siem_alerts': True},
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
        "title": 'Enterprise Legacy IPv6 Transition Tunnel Block (Teredo / 6to4 RFC 3056 / ISATAP Bypass-Prevention) Auditor',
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


@router.post("/api/v1/network/ipv6-teredo-6to4-isatap-block-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("perimeter_firewalls") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/ipv6-teredo-6to4-isatap-block-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

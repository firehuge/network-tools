"""Enterprise IPv6-Only 464XLAT (RFC 6877), DNS64 (RFC 6147) & PREF64 (RFC 8781) Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_IPV6_ONLY_464XLAT_DNS64_PREF64_SEC = [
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

_STANDARDS = ['RFC 6877 (464XLAT)', 'RFC 6147 (DNS64)', 'RFC 8781 (PREF64 RA)', 'RFC 4890 (ICMPv6)']

_CHECKS = [('nat64_plat_rfc1918_bogon_excluded', 'NAT64/PLAT gateways block translation of RFC 1918, link-local, loopback, and bogon IPv4 destinations', 'CRITICAL', 25, 'Configure explicit NAT64/DNS64 exclusion lists blocking private, loopback, metadata, and bogon IPv4 prefixes from synthesis.'), ('dns64_dnssec_validation_preserving', 'DNS64 resolvers validate DNSSEC before synthesizing AAAA records and honor client DO-bit exclusion rules', 'CRITICAL', 25, 'Enable DNSSEC validation on DNS64 resolvers and ensure AAAA synthesis never masks BOGUS DNSSEC signatures.'), ('pref64_ra_guard_and_dhcpv6_shield', 'Access switches enforce RA-Guard/DHCPv6-Shield so only authorized routers advertise RFC 8781 PREF64 options', 'HIGH', 20, 'Deploy IPv6 First-Hop Security (RA-Guard, DHCPv6-Guard, ND Inspection) to prevent rogue PREF64 traffic hijacking.'), ('icmpv6_rfc4890_filtering_enforced', 'Perimeter firewalls enforce RFC 4890 ICMPv6 filtering (permitting PTB/ND while blocking RH0/redirect abuse)', 'HIGH', 15, 'Apply RFC 4890 ICMPv6 policy allowing essential Path-MTU Packet-Too-Big messages while dropping spoofed redirects and extension-header attacks.'), ('nat64_session_logging_port_quotas', 'NAT64/PLAT logs deterministic 6-to-4 subscriber mappings with per-host port quotas to stop pool exhaustion', 'MEDIUM', 15, 'Enable high-speed NAT64 translation logging (IPFIX/syslog) and per-client port allocation caps for attribution and DoS resilience.')]

_DEFAULT_ITEMS = [
    {'name': 'campus-ipv6-464xlat-plat-01', 'platform': 'panos-jool-nat64-plat', 'cidr': '2001:db8:64:ff9b::/96', 'nat64_plat_rfc1918_bogon_excluded': True, 'dns64_dnssec_validation_preserving': True, 'pref64_ra_guard_and_dhcpv6_shield': True, 'icmpv6_rfc4890_filtering_enforced': True, 'nat64_session_logging_port_quotas': True},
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
        "title": 'Enterprise IPv6-Only 464XLAT (RFC 6877), DNS64 (RFC 6147) & PREF64 (RFC 8781) Firewall Auditor',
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


@router.post("/api/v1/network/ipv6-only-464xlat-dns64-pref64-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("xlat_gateways") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/ipv6-only-464xlat-dns64-pref64-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

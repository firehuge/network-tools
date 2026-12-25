"""Enterprise MPLS L3VPN PE-CE Loop-Prevention (RFC 4577 OSPF Sham-Link / BGP SoO) Boundary Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_MPLS_L3VPN_SHAM_LINK_SOO_SEC = [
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

_STANDARDS = ['RFC 4577 (OSPF PE-CE)', 'RFC 4364 (BGP/MPLS VPN)', 'RFC 8326 (Graceful Shutdown)', 'NIST SP 800-53 SC-7']

_CHECKS = [('bgp_soo_ext_community_multihomed_ce', 'Multi-homed CE PE interfaces tag inbound routes with BGP Site-of-Origin (SoO) extended communities to block backdoor routing loops', 'CRITICAL', 25, 'Configure deterministic BGP SoO extended communities on every dual-homed PE-CE VRF attachment circuit.'), ('ospf_dn_bit_domain_tag_and_sham_auth', 'OSPF PE-CE VRFs enforce RFC 4577 Down-Bit (DN) and Domain-Tag loop checks, with HMAC-SHA authentication on every OSPF Sham-Link', 'CRITICAL', 25, 'Verify OSPF DN-bit/domain-tag verification remains enabled on PE VRFs and authenticate all PE-to-PE Sham-Link loopbacks.'), ('vrf_max_routes_and_ce_prefix_list_capped', 'Each tenant VRF enforces strict maximum-routes limits and explicit PE-CE inbound prefix-lists to prevent core RIB exhaustion', 'HIGH', 20, 'Set VRF maximum-routes with warning/reinstall thresholds and bind explicit prefix-lists on every CE peering session.'), ('inter_vrf_leaking_fw_anchored_only', 'Cross-VRF Route-Target imports are strictly prohibited except through stateful NGFW service-VRF inspection anchors', 'HIGH', 15, 'Audit all VRF route-target import/export policies to eliminate uninspected inter-tenant route leaks.'), ('vrf_prefix_breach_and_sham_flap_siem', 'VRF maximum-route warnings, SoO loop drops, and Sham-Link adjacency flaps stream alerts to central SIEM', 'MEDIUM', 15, 'Forward PE-CE VRF route-limit traps and OSPF Sham-Link state transitions to NOC/SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'mpls-pe-vrf-shamlink-01', 'platform': 'iosxr-junos-iosxe-mpls-pe', 'cidr': '192.0.2.221/32', 'bgp_soo_ext_community_multihomed_ce': True, 'ospf_dn_bit_domain_tag_and_sham_auth': True, 'vrf_max_routes_and_ce_prefix_list_capped': True, 'inter_vrf_leaking_fw_anchored_only': True, 'vrf_prefix_breach_and_sham_flap_siem': True},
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
        "title": 'Enterprise MPLS L3VPN PE-CE Loop-Prevention (RFC 4577 OSPF Sham-Link / BGP SoO) Boundary Auditor',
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


@router.post("/api/v1/network/mpls-l3vpn-sham-link-soo-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("pe_vrfs") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/mpls-l3vpn-sham-link-soo-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

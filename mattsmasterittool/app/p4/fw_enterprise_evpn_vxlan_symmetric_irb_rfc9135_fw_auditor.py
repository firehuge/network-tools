"""Enterprise EVPN-VXLAN Symmetric IRB (RFC 9135) & Type-5 VRF Route-Leaking Microsegmentation Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_EVPN_VXLAN_SYMMETRIC_IRB_RFC9135_SEC = [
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

_STANDARDS = ['RFC 9135 (EVPN Symmetric IRB)', 'RFC 9136 (EVPN Type-5)', 'RFC 8365 (NVO EVPN)', 'NIST SP 800-207']

_CHECKS = [('l3vni_route_target_strict_tenant_isolation', 'EVPN L3VNI Route-Targets (RT import/export) enforce strict tenant VRF separation with zero accidental cross-VRF leakage', 'CRITICAL', 25, 'Audit every tenant VRF L3VNI RT import/export map and require explicit firewall-anchored service-chaining for any inter-VRF routing.'), ('evpn_type5_prefix_filter_and_fw_chaining', 'EVPN Type-5 IP-Prefix routes between security zones traverse stateful NGFW border-leaf inspection rather than direct spine shortcuts', 'CRITICAL', 25, 'Apply route-maps on EVPN Type-5 import/export so inter-zone prefixes steer through stateful NGFW service-leaf VRFs.'), ('arp_nd_suppression_and_mac_mobility_lock', 'Leaf switches enforce EVPN ARP/ND suppression, rogue-VTEP VXLAN ACLs, and MAC-mobility duplicate-detection freezes', 'HIGH', 20, 'Enable ARP/ND suppression and MAC-move threshold dampening on all EVPN VTEPs to block lateral spoofing and BUM storms.'), ('bgp_evpn_spine_auth_and_gtsm_enforced', 'Overlay MP-BGP EVPN sessions between leafs and route-reflector spines enforce TCP-AO/MD5 auth and strict max-prefix limits', 'HIGH', 15, 'Authenticate all overlay EVPN BGP sessions with TCP-AO/key-chains and cap EVPN route counts per leaf peer.'), ('vrf_leak_and_mac_dup_siem_telemetry', 'EVPN duplicate-MAC freezes, unexpected Type-5 RT imports, and VTEP peer flaps stream alerts to central SIEM', 'MEDIUM', 15, 'Export EVPN MAC-mobility freeze events and BGP L2VPN-EVPN route-table diffs to SIEM for continuous microsegmentation verification.')]

_DEFAULT_ITEMS = [
    {'name': 'dc-evpn-vxlan-sym-irb-01', 'platform': 'arista-eos-nxos-junos-evpn', 'cidr': '192.0.2.204/32', 'l3vni_route_target_strict_tenant_isolation': True, 'evpn_type5_prefix_filter_and_fw_chaining': True, 'arp_nd_suppression_and_mac_mobility_lock': True, 'bgp_evpn_spine_auth_and_gtsm_enforced': True, 'vrf_leak_and_mac_dup_siem_telemetry': True},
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
        "title": 'Enterprise EVPN-VXLAN Symmetric IRB (RFC 9135) & Type-5 VRF Route-Leaking Microsegmentation Auditor',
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


@router.post("/api/v1/network/evpn-vxlan-symmetric-irb-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("evpn_fabrics") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/evpn-vxlan-symmetric-irb-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

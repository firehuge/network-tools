"""Enterprise Data-Center Spine-Leaf MLAG / Cisco vPC Peer-Link Keepalive & Split-Brain Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_DC_MLAG_VPC_SPLIT_BRAIN_SEC = [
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

_STANDARDS = ['Cisco NX-OS vPC Hardening', 'Arista MLAG Best Practices', 'NIST SP 800-53 SC-5 (Availability)', 'DC Fabric Resilience']

_CHECKS = [('dedicated_oob_keepalive_vrf', 'MLAG / vPC Peer-Keepalive runs over a dedicated out-of-band link/VRF (never routed across the Peer-Link)', 'CRITICAL', 25, 'Isolate vPC/MLAG peer-keepalive on a dedicated point-to-point or OOB management VRF completely independent of the peer-link.'), ('dual_active_split_brain_protected', 'Dual-active / split-brain detection, auto-recovery, and deterministic primary role priority configured', 'CRITICAL', 25, 'Configure explicit role priority, auto-recovery timers, and dual-active secondary-port shutdown to prevent L2/L3 split-brain black-holing.'), ('peer_gateway_and_arp_sync_active', 'Peer-Gateway, Peer-Switch, and ARP/ND table synchronization enabled with zero Type-1 consistency mismatches', 'HIGH', 20, 'Enable peer-gateway, peer-switch, and IP ARP/ND sync across both MLAG/vPC peers and continuously audit Type-1 parameter parity.'), ('orphan_port_suspend_enforced', 'Single-homed orphan ports configured with suspend-on-peer-link-loss to prevent silent traffic black-holing', 'HIGH', 15, 'Apply vpc orphan-port suspend / mlag reload-delay policies so single-homed firewalls/load-balancers fail over cleanly.'), ('mlag_consistency_alerts_siem', 'vPC/MLAG Type-1/Type-2 consistency failures, keepalive timeouts, and LACP member drops alerted in SIEM', 'MEDIUM', 15, 'Stream MLAG/vPC consistency and keepalive state transitions via syslog/SNMPv3 to NOC/SOC SIEM for proactive remediation.')]

_DEFAULT_ITEMS = [
    {'name': 'dc1-leaf-vpc-pair-01-02', 'platform': 'cisco-nxos-9k-vpc', 'cidr': '192.0.2.174/32', 'dedicated_oob_keepalive_vrf': True, 'dual_active_split_brain_protected': True, 'peer_gateway_and_arp_sync_active': True, 'orphan_port_suspend_enforced': True, 'mlag_consistency_alerts_siem': True},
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
        "auditor": "DC MLAG / vPC Split-Brain Guard",
        "title": "Enterprise Data-Center Spine-Leaf MLAG / Cisco vPC Peer-Link Keepalive & Split-Brain Firewall Auditor",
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


@router.post("/api/v1/network/dc-mlag-vpc-peer-splitbrain-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("mlag_pairs") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/dc-mlag-vpc-peer-splitbrain-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

"""Enterprise BGP EVPN-MPLS / Multihoming ESI (RFC 7432) & Split-Horizon Loop-Guard Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_EVPN_MPLS_ESI_MULTIHOMING_SEC = [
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

_STANDARDS = ['RFC 7432 (BGP MPLS-Based EVPN)', 'RFC 8584 (DF Election)', 'RFC 9136 (IP Prefix Route)', 'Carrier Core Hardening']

_CHECKS = [('esi_split_horizon_label_enforced', 'RFC 7432 ESI split-horizon label filtering enforced on all active-active multihomed PE links to prevent BUM loops', 'CRITICAL', 25, 'Verify ESI split-horizon labels are allocated and enforced on every active-active multihomed Ethernet Segment across PE pairs.'), ('mac_mobility_dampening_active', 'EVPN Type-2 MAC-mobility sequence-number dampening enabled to contain MAC spoofing and duplicate-MAC storms', 'CRITICAL', 25, 'Enable EVPN MAC duplicate-detection and move dampening (e.g. 5 moves in 180s -> freeze) with immediate NOC/SOC alerting.'), ('mpls_label_spoof_ingress_blocked', 'External customer-facing PE interfaces drop MPLS-labeled packets (no untrusted label-stack injection)', 'HIGH', 20, 'Disable MPLS processing on all untrusted CE/access interfaces and apply strict edge ACLs to block forged MPLS label stacks.'), ('rt_vrf_cross_tenant_leak_audited', 'EVPN Route-Target (RT) import/export policies audited for zero unintended cross-tenant VRF/EVI route leaking', 'HIGH', 15, 'Enforce automated RT import/export boundary checks and BGP maximum-prefix limits per EVI/VRF tenant.'), ('df_election_flap_siem_streamed', 'Designated Forwarder (DF) election flaps, ESI peer drops, and MAC-freeze events streamed to SIEM', 'MEDIUM', 15, 'Use HRW DF election (RFC 8584) for deterministic failover and export EVPN DF/MAC-mobility alarms to central SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'core-pe01-evpn-mpls-ash', 'platform': 'junos-mx-evpn-mpls', 'cidr': '192.0.2.172/32', 'esi_split_horizon_label_enforced': True, 'mac_mobility_dampening_active': True, 'mpls_label_spoof_ingress_blocked': True, 'rt_vrf_cross_tenant_leak_audited': True, 'df_election_flap_siem_streamed': True},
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
        "auditor": "EVPN-MPLS ESI Split-Horizon Guard",
        "title": "Enterprise BGP EVPN-MPLS / Multihoming ESI (RFC 7432) & Split-Horizon Loop-Guard Firewall Auditor",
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


@router.post("/api/v1/network/evpn-mpls-esi-multihoming-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("evpn_pes") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/evpn-mpls-esi-multihoming-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

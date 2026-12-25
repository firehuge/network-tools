"""Enterprise BCP 38 / Strict uRPF (RFC 3704 / RFC 8704 EFP-uRPF) Anti-Spoofing Edge Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_BCP38_URPF_RFC3704_ANTISPOOF_SEC = [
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

_STANDARDS = ['RFC 2827 (BCP 38)', 'RFC 3704 (uRPF)', 'RFC 8704 (EFP-uRPF)', 'MANRS Anti-Spoofing']

_CHECKS = [('strict_urpf_customer_and_access_edges', 'Single-homed customer, branch, and campus edge interfaces enforce Strict uRPF (RFC 3704) for IPv4 and IPv6', 'CRITICAL', 25, 'Enable IPv4/IPv6 Strict uRPF on single-homed edge interfaces to drop spoofed source packets at wire speed.'), ('efp_urpf_or_bcp38_acl_multihomed_peering', 'Multi-homed WAN/transit edges enforce Enhanced Feasible-Path uRPF (RFC 8704) or explicit BCP 38 egress prefix ACLs', 'CRITICAL', 25, 'Deploy RFC 8704 EFP-uRPF (or automated IRR/ROA-derived egress ACLs) on multi-homed peering links to block reflection-source spoofing.'), ('bogon_martian_ingress_egress_filtered', 'Edge firewalls and border routers drop RFC 1918, RFC 6890 special-purpose, and unallocated bogon prefixes on external links', 'HIGH', 20, 'Bind IPv4/IPv6 bogon and martian ingress/egress filters on all Internet-facing interfaces and refresh from Team Cymru/IANA.'), ('ipv6_savi_and_dhcp_snooping_access_layer', 'Access switches enforce IPv4 Dynamic ARP Inspection / IP Source Guard and IPv6 SAVI (RFC 7039) binding tables', 'HIGH', 15, 'Enable IP Source Guard and IPv6 SAVI on edge switch ports so compromised hosts cannot forge sibling subnet addresses.'), ('urpf_drop_counters_and_spoof_siem_alerts', 'uRPF/BCP 38 drop counters export via SNMPv3/gNMI and trigger SOC alerts on sudden spoofed-packet spikes', 'MEDIUM', 15, 'Stream per-interface uRPF and anti-spoofing ACL drop telemetry to SIEM to detect botnet reflection campaigns early.')]

_DEFAULT_ITEMS = [
    {'name': 'edge-border-urpf-bcp38-01', 'platform': 'iosxr-junos-panos-fortios-edge', 'cidr': '192.0.2.201/32', 'strict_urpf_customer_and_access_edges': True, 'efp_urpf_or_bcp38_acl_multihomed_peering': True, 'bogon_martian_ingress_egress_filtered': True, 'ipv6_savi_and_dhcp_snooping_access_layer': True, 'urpf_drop_counters_and_spoof_siem_alerts': True},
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
        "title": 'Enterprise BCP 38 / Strict uRPF (RFC 3704 / RFC 8704 EFP-uRPF) Anti-Spoofing Edge Firewall Auditor',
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


@router.post("/api/v1/network/bcp38-urpf-antispoof-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("edge_routers") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/bcp38-urpf-antispoof-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

"""Enterprise Perimeter UPnP-IGD / NAT-PMP / PCP (RFC 6887) Unauthorized Pinholing & SSDP Block Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_UPNP_NATPMP_PCP_PINHOLE_SEC = [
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

_STANDARDS = ['RFC 6887 (PCP)', 'RFC 6886 (NAT-PMP)', 'CISA Edge Hardening', 'CIS Firewall Benchmark']

_CHECKS = [('upnp_igd_wan_and_lan_pinholing_disabled', 'UPnP Internet Gateway Device (IGD) dynamic port-mapping daemon is completely disabled on all enterprise/branch firewalls', 'CRITICAL', 25, 'Disable UPnP-IGD globally on all edge firewalls, SD-WAN appliances, and branch gateways to eliminate silent malware port-forwarding.'), ('nat_pmp_udp5351_and_pcp_blocked_or_auth', 'NAT-PMP (UDP/5351) and unauthenticated PCP (RFC 6887) pinholing are disabled or restricted to authenticated CGNAT subscriber pools', 'CRITICAL', 25, 'Disable NAT-PMP and unauthenticated PCP daemons on enterprise gateways, permitting PCP only where RFC 7652 authenticated CGNAT requires it.'), ('ssdp_udp1900_wan_reflection_dropped', 'Perimeter firewalls drop SSDP (UDP/1900) ingress/egress traffic to prevent DDoS amplification and CallStranger SSRF abuse', 'HIGH', 20, 'Block UDP/1900 SSDP across all WAN/DMZ and inter-VLAN firewall boundaries and keep multicast discovery local to isolated IoT segments.'), ('explicit_change_controlled_dnat_only', 'Inbound DNAT/port-forward rules exist solely via change-controlled firewall policy with zero dynamic/ephemeral pinhole entries', 'HIGH', 15, 'Audit firewall NAT tables continuously against change-managed configuration baselines to detect unauthorized dynamic port forwards.'), ('pinhole_attempt_and_ssdp_siem_alerts', 'Internal host attempts to invoke UPnP/NAT-PMP/PCP or transmit outbound SSDP stream alerts to central SIEM', 'MEDIUM', 15, 'Log denied UDP/1900 and UDP/5351 packets on internal gateways to SIEM to identify compromised endpoints or rogue consumer routers.')]

_DEFAULT_ITEMS = [
    {'name': 'branch-perimeter-upnp-guard-01', 'platform': 'panos-fortios-pfsense-edge', 'cidr': '198.51.100.222/32', 'upnp_igd_wan_and_lan_pinholing_disabled': True, 'nat_pmp_udp5351_and_pcp_blocked_or_auth': True, 'ssdp_udp1900_wan_reflection_dropped': True, 'explicit_change_controlled_dnat_only': True, 'pinhole_attempt_and_ssdp_siem_alerts': True},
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
        "title": 'Enterprise Perimeter UPnP-IGD / NAT-PMP / PCP (RFC 6887) Unauthorized Pinholing & SSDP Block Auditor',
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


@router.post("/api/v1/network/upnp-natpmp-pcp-pinhole-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("perimeter_gateways") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/upnp-natpmp-pcp-pinhole-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

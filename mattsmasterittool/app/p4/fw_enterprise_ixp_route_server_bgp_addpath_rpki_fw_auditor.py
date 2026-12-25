"""Enterprise IXP Route-Server, BGP Add-Path & RPKI-Invalid Drop Policy Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_IXP_ROUTE_SERVER_ADDPATH_RPKI_SEC = [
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

_STANDARDS = ['RFC 6811 (RPKI ROV)', 'RFC 9234 (BGP Roles)', 'RFC 5082 (GTSM)', 'MANRS IXP / Network Operator']

_CHECKS = [('rpki_invalid_strict_drop', 'IXP peering borders and route-server sessions strictly drop RPKI-Invalid prefixes per RFC 6811', 'CRITICAL', 25, 'Enable RPKI Route Origin Validation (RTR/Routinator) on all IXP border routers and drop RPKI-Invalid routes unconditionally.'), ('irr_peeringdb_max_prefix_strict', 'Automated IRR/PeeringDB prefix-list filters and strict max-prefix teardown thresholds enforced per peer', 'CRITICAL', 25, 'Generate inbound peer prefix-lists automatically from IRR/RADb/PeeringDB and enforce strict maximum-prefix limits to stop route leaks.'), ('rfc9234_bgp_roles_otc_enforced', 'RFC 9234 BGP Roles (peer / rs-client) and Only-To-Customer (OTC) attribute enforced to prevent lateral route leaks', 'HIGH', 20, 'Configure RFC 9234 BGP Roles on every eBGP/IXP session so OTC attributes automatically block accidental transit leaks.'), ('gtsm_ttl255_and_tcp_ao_enabled', 'GTSM (RFC 5082 TTL=255) and TCP-AO/MD5 session authentication active on directly attached IXP peers', 'HIGH', 15, 'Enable Generalized TTL Security Mechanism (TTL=255) and TCP-AO/MD5 authentication on all IXP fabric BGP sessions.'), ('graceful_shutdown_and_bmp_siem', 'RFC 8326 GRACEFUL_SHUTDOWN community supported and BGP peer flap/prefix-limit alerts exported to SIEM', 'MEDIUM', 15, 'Honor RFC 8326 GRACEFUL_SHUTDOWN (65535:0) for zero-drop maintenance and stream IXP BGP/RPKI telemetry to NOC/SOC SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'equinix-ash-ixp-border-01', 'platform': 'arista-eos-ixp-border', 'cidr': '192.0.2.164/32', 'rpki_invalid_strict_drop': True, 'irr_peeringdb_max_prefix_strict': True, 'rfc9234_bgp_roles_otc_enforced': True, 'gtsm_ttl255_and_tcp_ao_enabled': True, 'graceful_shutdown_and_bmp_siem': True},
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
        "auditor": "IXP Route-Server & RPKI Guard",
        "title": "Enterprise IXP Route-Server, BGP Add-Path & RPKI-Invalid Drop Policy Firewall Auditor",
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


@router.post("/api/v1/network/ixp-route-server-addpath-rpki-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("ixp_borders") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/ixp-route-server-addpath-rpki-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

"""Enterprise Broadband / Carrier PPPoE (RFC 2516) BNG Subscriber Isolation & PADI-Flood Guard Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_PPPOE_BNG_SUBSCRIBER_ISO_SEC = [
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

_STANDARDS = ['RFC 2516 (PPPoE)', 'RFC 4638 (PPPoE MTU)', 'TR-101 (BNG Access)', 'NIST SP 800-53 SC-7']

_CHECKS = [('pppoe_ia_and_subscriber_p2p_isolation', 'Access aggregation nodes enforce PPPoE Intermediate Agent (TR-101) and strict subscriber-to-subscriber L2 isolation (split-horizon)', 'CRITICAL', 25, 'Enable PPPoE Intermediate Agent circuit-id insertion and L2 port-isolation on DSLAM/OLT/aggregation switches.'), ('padi_flood_rate_limit_and_per_mac_session_cap', 'BNG gateways enforce PADI/PADR discovery rate limits and strict per-MAC/per-VLAN concurrent PPPoE session ceilings', 'CRITICAL', 25, 'Configure BNG PPPoE throttle/lockout timers and per-MAC session limits (<=2) to prevent control-plane session-table exhaustion.'), ('chap_eap_radius_over_radsec_no_pap', 'Subscriber PPP authentication enforces CHAP/EAP over RadSec/IPsec-protected RADIUS (cleartext PAP and unencrypted RADIUS disabled)', 'HIGH', 20, 'Disable cleartext PAP on BNG virtual-templates and secure BNG-to-AAA RADIUS exchanges over RadSec or IPsec.'), ('urpf_strict_and_bcp38_per_subscriber_session', 'Each dynamic PPPoE subscriber virtual-access interface enforces Strict uRPF and anti-spoofing filters bound to assigned IPv4/IPv6 prefixes', 'HIGH', 15, 'Apply per-session Strict uRPF and IPv6 prefix-binding ACLs via RADIUS dynamic profiles on every active BNG subscriber.'), ('padi_lockout_and_aaa_reject_siem_alerts', 'PPPoE PADI flood lockouts, rogue-AC detection, and mass RADIUS authentication failures stream alerts to central SIEM', 'MEDIUM', 15, 'Export BNG PPPoE session-throttle traps and AAA rejection spikes to NOC/SIEM for early DDoS and credential-stuffing response.')]

_DEFAULT_ITEMS = [
    {'name': 'carrier-bng-pppoe-edge-01', 'platform': 'iosxr-junos-mx-bng-pppoe', 'cidr': '192.0.2.241/32', 'pppoe_ia_and_subscriber_p2p_isolation': True, 'padi_flood_rate_limit_and_per_mac_session_cap': True, 'chap_eap_radius_over_radsec_no_pap': True, 'urpf_strict_and_bcp38_per_subscriber_session': True, 'padi_lockout_and_aaa_reject_siem_alerts': True},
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
        "title": 'Enterprise Broadband / Carrier PPPoE (RFC 2516) BNG Subscriber Isolation & PADI-Flood Guard Auditor',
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


@router.post("/api/v1/network/pppoe-bng-subscriber-iso-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("bng_gateways") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/pppoe-bng-subscriber-iso-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

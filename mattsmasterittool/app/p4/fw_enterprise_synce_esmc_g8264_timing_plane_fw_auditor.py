"""Enterprise Synchronous Ethernet (SyncE / ITU-T G.8264 ESMC) Timing-Plane Anti-Spoofing Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SYNCE_ESMC_G8264_TIMING_SEC = [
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

_STANDARDS = ['ITU-T G.8264 (ESMC)', 'ITU-T G.8262 (EEC)', 'ITU-T G.781 (SSM)', 'NIST SP 800-82r3']

_CHECKS = [('esmc_ql_enabled_untrusted_ports_blocked', 'ESMC slow-protocol frames (01:80:C2:00:00:02) are filtered on all untrusted access/customer edge ports', 'CRITICAL', 25, 'Block ESMC/SyncE SSM frames on non-timing interfaces and restrict clock-source selection to designated primary/backup trunks.'), ('ql_dnu_squelch_and_holdover_guard', 'QL-DNU (Do Not Use) loop prevention and calibrated holdover thresholds prevent rogue QL-PRC clock hijacking', 'CRITICAL', 25, 'Enable ESMC QL-enabled mode with DNU loop suppression and automatic holdover fallback when QL degrades below QL-SEC.'), ('redundant_prc_gnss_and_terrestrial_feed', 'Core timing nodes maintain dual independent PRC references (GNSS + terrestrial optical/Cesium) to resist jamming', 'HIGH', 20, 'Pair GNSS timing receivers with diverse terrestrial SyncE/PTP references and cross-check phase offsets continuously.'), ('synce_control_plane_policing_active', 'Hardware CoPP policers cap ESMC PDU ingress rates to prevent slow-protocol CPU exhaustion on line cards', 'HIGH', 15, 'Apply dedicated CoPP rate limits for ITU-T G.8264 ESMC slow-protocol frames on all timing-capable trunk ports.'), ('clock_switchover_and_ql_siem_telemetry', 'SyncE clock-source switchovers, QL downgrades, and holdover entries emit signed SNMPv3/gNMI alerts to SIEM', 'MEDIUM', 15, 'Stream SyncE/ESMC state transitions and frequency-offset telemetry to NOC/SIEM with automated escalation on holdover.')]

_DEFAULT_ITEMS = [
    {'name': 'core-synce-esmc-gm-01', 'platform': 'iosxr-junos-arista-synce', 'cidr': '192.0.2.191/32', 'esmc_ql_enabled_untrusted_ports_blocked': True, 'ql_dnu_squelch_and_holdover_guard': True, 'redundant_prc_gnss_and_terrestrial_feed': True, 'synce_control_plane_policing_active': True, 'clock_switchover_and_ql_siem_telemetry': True},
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
        "title": 'Enterprise Synchronous Ethernet (SyncE / ITU-T G.8264 ESMC) Timing-Plane Anti-Spoofing Auditor',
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


@router.post("/api/v1/network/synce-esmc-g8264-timing-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("synce_nodes") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/synce-esmc-g8264-timing-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

"""Enterprise BGP Long-Lived Graceful Restart (RFC 9494 LLGR) & Send-Hold-Timer DoS Resilience Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_BGP_LLGR_RFC9494_SEND_HOLD_DOS_SEC = [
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

_STANDARDS = ['RFC 9494 (BGP LLGR)', 'RFC 9687 (BGP Send Hold Timer)', 'RFC 4724 (BGP GR)', 'RFC 8538 (Notification GR)']

_CHECKS = [('llgr_stale_community_depref_enforced', 'BGP LLGR-enabled peers tag retained routes with WELL-KNOWN LLGR_STALE (65535:6) and de-prefer them below live paths', 'CRITICAL', 25, 'Ensure LLGR_STALE routes receive lowest local-preference and are never leaked to peers lacking LLGR capability.'), ('llgr_no_llgr_honored_and_stale_time_capped', 'Border routers honor NO_LLGR (65535:7) communities and cap LLGR stale-time timers (<=3600s) to avoid zombie blackholes', 'CRITICAL', 25, 'Respect NO_LLGR route withdrawal immediately and bound LLGR stale-time per peer group so dead transit paths do not linger.'), ('bgp_send_hold_timer_rfc9687_active', 'BGP speakers enable RFC 9687 Send Hold Timer so stalled/zero-window peers cannot freeze outbound update queues', 'HIGH', 20, 'Enable BGP Send Hold Timer on all eBGP/iBGP sessions to automatically tear down wedged TCP peers causing route-server memory growth.'), ('gr_notification_rfc8538_and_max_prefix', 'Graceful Restart excludes administrative/max-prefix/RPKI-invalid resets from stale-route retention', 'HIGH', 15, 'Configure RFC 8538 Graceful Restart exclusions so security-triggered session resets withdraw routes immediately.'), ('llgr_stale_count_and_send_hold_siem_alerts', 'Elevated LLGR_STALE prefix counts and Send-Hold-Timer resets generate high-priority NOC/SIEM alerts', 'MEDIUM', 15, 'Export BMP/gNMI BGP GR/LLGR stale-prefix gauges and Send-Hold-Timer teardown events to central monitoring and SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'border-bgp-llgr-sendhold-01', 'platform': 'junos-iosxr-arista-frr-bgp', 'cidr': '192.0.2.194/32', 'llgr_stale_community_depref_enforced': True, 'llgr_no_llgr_honored_and_stale_time_capped': True, 'bgp_send_hold_timer_rfc9687_active': True, 'gr_notification_rfc8538_and_max_prefix': True, 'llgr_stale_count_and_send_hold_siem_alerts': True},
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
        "title": 'Enterprise BGP Long-Lived Graceful Restart (RFC 9494 LLGR) & Send-Hold-Timer DoS Resilience Auditor',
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


@router.post("/api/v1/network/bgp-llgr-send-hold-dos-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("bgp_borders") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/bgp-llgr-send-hold-dos-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

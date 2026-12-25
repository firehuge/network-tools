"""Enterprise Carrier VPLS (RFC 4761 / RFC 4762) Split-Horizon, MAC-Limit & MAC-Withdrawal Storm Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_VPLS_BGP_MAC_WITHDRAW_SEC = [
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

_STANDARDS = ['RFC 4761 (BGP VPLS)', 'RFC 4762 (LDP VPLS)', 'RFC 7361 (LDP MAC-Flush)', 'NIST SP 800-53 SC-7']

_CHECKS = [('vpls_full_mesh_split_horizon_enforced', 'VPLS PE instances enforce strict full-mesh pseudowire split-horizon forwarding to guarantee loop-free L2 transport without STP leaks', 'CRITICAL', 25, 'Verify split-horizon group membership on every VPLS core pseudowire so frames received from one PE are never reflected to another.'), ('per_vsi_mac_limit_and_mac_move_lock', 'Every VPLS Virtual Switch Instance (VSI) enforces strict per-AC and per-VSI MAC-table limits and MAC-flap dampening', 'CRITICAL', 25, 'Set deterministic MAC-count ceilings and MAC-move action-drop policies on every customer attachment circuit to block CAM exhaustion.'), ('bum_storm_control_policers_on_every_ac', 'Broadcast, Unknown-Unicast, and Multicast (BUM) traffic is hardware-policed on every VPLS attachment circuit', 'HIGH', 20, 'Apply tight ingress BUM policers (kbps/percentage) on all VPLS customer interfaces to prevent cross-site flooding DoS.'), ('ldp_bgp_vpls_auth_and_mac_withdraw_throttled', 'VPLS signaling (BGP RFC 4761 / LDP RFC 4762) enforces TCP-AO/MD5 auth and throttles MAC-Withdrawal TLVs against flush storms', 'HIGH', 15, 'Authenticate all PE-to-PE VPLS control sessions and configure MAC-withdraw rate-limiting so flapping ACs cannot trigger core-wide flooding.'), ('mac_limit_and_bum_drop_siem_telemetry', 'VSI MAC-limit breaches, BUM storm-control drops, and excessive MAC-withdrawal events stream alerts to central SIEM', 'MEDIUM', 15, 'Export VPLS MAC-table utilization, BUM policer drop counters, and MAC-flush traps to NOC/SIEM.')]

_DEFAULT_ITEMS = [
    {'name': 'metro-pe-vpls-vsi-01', 'platform': 'iosxr-junos-arista-vpls', 'cidr': '203.0.113.243/32', 'vpls_full_mesh_split_horizon_enforced': True, 'per_vsi_mac_limit_and_mac_move_lock': True, 'bum_storm_control_policers_on_every_ac': True, 'ldp_bgp_vpls_auth_and_mac_withdraw_throttled': True, 'mac_limit_and_bum_drop_siem_telemetry': True},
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
        "title": 'Enterprise Carrier VPLS (RFC 4761 / RFC 4762) Split-Horizon, MAC-Limit & MAC-Withdrawal Storm Auditor',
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


@router.post("/api/v1/network/vpls-bgp-mac-withdraw-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("vpls_instances") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/vpls-bgp-mac-withdraw-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

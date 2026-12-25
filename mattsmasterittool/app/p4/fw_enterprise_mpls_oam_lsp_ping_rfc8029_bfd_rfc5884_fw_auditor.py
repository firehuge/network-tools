"""Enterprise MPLS OAM LSP-Ping (RFC 8029) & MPLS-BFD (RFC 5884) Control-Plane Anti-Spoofing Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_MPLS_OAM_LSP_PING_BFD_SEC = [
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

_STANDARDS = ['RFC 8029 (MPLS LSP Ping)', 'RFC 5884 (MPLS BFD)', 'RFC 7726 (LSP Ping Auth)', 'NIST SP 800-53 SC-8']

_CHECKS = [('udp3503_lsp_ping_blocked_from_ce_and_external', 'PE and P routers drop MPLS LSP Ping (UDP/3503) and 127.0.0.0/8 IPv4 / ::ffff:127.0.0.0/104 OAM probes arriving from CE/untrusted links', 'CRITICAL', 25, 'Enforce ingress ACLs on all CE-facing and external interfaces blocking UDP/3503 and spoofed 127/8 loopback OAM payloads.'), ('mpls_bfd_rfc5884_auth_and_ttl1_enforced', 'MPLS LSP BFD sessions enforce cryptographic authentication and strict TTL=1 / Alert-Label validation to block forged LSP teardown', 'CRITICAL', 25, 'Enable MPLS-BFD authentication and verify router-alert/TTL=1 constraints so tenant packets cannot inject spoofed BFD-Down control frames.'), ('mpls_oam_copp_hardware_policer_active', 'Hardware CoPP policers strictly cap UDP/3503 LSP-Ping and Router-Alert (Label 1) punt rates to protect LSR route-processor CPU', 'HIGH', 20, 'Bind dedicated CoPP rate-limiters for MPLS OAM UDP/3503 and Label-1 exceptions on every core P/PE router.'), ('mpls_ttl_propagate_disabled_core_hidden', 'PE routers disable MPLS IP TTL propagation toward untrusted customer/external VRFs so internal core LSR topology stays hidden', 'HIGH', 15, 'Configure no-mpls-ip-propagate-ttl on PE borders so external traceroutes cannot enumerate internal MPLS core router loopbacks.'), ('oam_punt_drops_and_lsp_fail_siem_alerts', 'MPLS OAM CoPP drops, LSP-Ping FEC-mismatch faults, and MPLS-BFD session flaps stream alerts to central SIEM', 'MEDIUM', 15, 'Forward MPLS OAM CoPP drop telemetry and LSP-BFD down events to NOC/SIEM for real-time transport-plane integrity monitoring.')]

_DEFAULT_ITEMS = [
    {'name': 'core-mpls-lsr-oam-01', 'platform': 'iosxr-junos-nokia-sr-mpls', 'cidr': '198.51.100.242/32', 'udp3503_lsp_ping_blocked_from_ce_and_external': True, 'mpls_bfd_rfc5884_auth_and_ttl1_enforced': True, 'mpls_oam_copp_hardware_policer_active': True, 'mpls_ttl_propagate_disabled_core_hidden': True, 'oam_punt_drops_and_lsp_fail_siem_alerts': True},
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
        "title": 'Enterprise MPLS OAM LSP-Ping (RFC 8029) & MPLS-BFD (RFC 5884) Control-Plane Anti-Spoofing Auditor',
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


@router.post("/api/v1/network/mpls-oam-lsp-ping-bfd-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("mpls_lsrs") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/mpls-oam-lsp-ping-bfd-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

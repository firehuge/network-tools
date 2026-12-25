"""Enterprise WAN L2TPv3 (RFC 3931) & Pseudowire Control-Plane (VCCV RFC 5085) Tunnel Isolation Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_L2TPV3_RFC3931_PSEUDOWIRE_VCCV_SEC = [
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

_STANDARDS = ['RFC 3931 (L2TPv3)', 'RFC 5085 (PW VCCV)', 'RFC 3985 (PWE3)', 'NIST SP 800-53 SC-7']

_CHECKS = [('l2tpv3_ipsec_esp_and_cookie64_enforced', 'L2TPv3 pseudowire tunnels traverse IPsec ESP transport encryption and require 64-bit session cookies (never raw cleartext IP/115)', 'CRITICAL', 25, 'Wrap all L2TPv3 IP/115 or UDP/1701 sessions in IPsec ESP-GCM and enforce 64-bit cookies to stop blind L2 frame injection.'), ('control_channel_hmac_auth_and_acl_pinned', 'L2TPv3 control connections enforce cryptographic message-digest authentication and loopback-pinned peering ACLs', 'CRITICAL', 25, 'Enable L2TPv3 control-channel authentication with rotated secrets and permit IP/115 only between authorized PE loopbacks.'), ('vccv_bfd_control_word_and_ttl1_guard', 'Pseudowire VCCV (RFC 5085) enforces Control Word (CW) verification and TTL=1 OAM isolation against payload spoofing', 'HIGH', 20, 'Enable PWE3 Control Word and Type-1 VCCV BFD probing so tenant frames cannot forge OAM faults or trigger false failover.'), ('l2_bpdu_storm_and_mac_limit_on_ac', 'Attachment Circuits (ACs) enforce per-pseudowire MAC-count caps, storm-control, and BPDU/CDP/LLDP tunneling guardrails', 'HIGH', 15, 'Apply MAC-limit ceilings and L2 control-protocol filtering on pseudowire attachment circuits to contain broadcast/STP blast radius.'), ('pw_flap_cookie_mismatch_siem_alerts', 'L2TPv3 cookie mismatches, VCCV BFD down transitions, and AC storm-control drops emit alerts to central SIEM', 'MEDIUM', 15, 'Stream L2TPv3 cookie-error counters and VCCV OAM state changes to NOC/SIEM for rapid tunnel-tampering detection.')]

_DEFAULT_ITEMS = [
    {'name': 'wan-pe-l2tpv3-pw-01', 'platform': 'iosxe-iosxr-junos-l2tpv3', 'cidr': '198.51.100.212/32', 'l2tpv3_ipsec_esp_and_cookie64_enforced': True, 'control_channel_hmac_auth_and_acl_pinned': True, 'vccv_bfd_control_word_and_ttl1_guard': True, 'l2_bpdu_storm_and_mac_limit_on_ac': True, 'pw_flap_cookie_mismatch_siem_alerts': True},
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
        "title": 'Enterprise WAN L2TPv3 (RFC 3931) & Pseudowire Control-Plane (VCCV RFC 5085) Tunnel Isolation Auditor',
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


@router.post("/api/v1/network/l2tpv3-pseudowire-vccv-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("pseudowires") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/l2tpv3-pseudowire-vccv-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

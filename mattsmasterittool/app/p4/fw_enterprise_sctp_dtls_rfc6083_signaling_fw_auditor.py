"""Enterprise SCTP-over-DTLS (RFC 6083) Multi-Homed Signaling Firewall & Init-Flood Guard Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SCTP_DTLS_RFC6083_SIGNALING_FW_SEC = [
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

_STANDARDS = ['RFC 9260 (SCTP)', 'RFC 6083 (DTLS/SCTP)', 'RFC 4895 (SCTP Auth)', '3GPP TS 33.210']

_CHECKS = [('sctp_dtls_or_ipsec_signaling_encrypted', 'External/inter-site SCTP signaling associations are protected by DTLS (RFC 6083) or IPsec ESP-GCM (never cleartext IP/132)', 'CRITICAL', 25, 'Enforce DTLS-over-SCTP (RFC 6083) or IPsec ESP tunnel protection on all telecom, 5G N2/S1, and enterprise SCTP signaling links.'), ('sctp_auth_rfc4895_and_asconf_locked', 'Dynamic address reconfiguration (ASCONF/ADD-IP) requires RFC 4895 SCTP-AUTH chunks to prevent multi-homed association hijacking', 'CRITICAL', 25, 'Require RFC 4895 authenticated chunks for ASCONF/ASCONF-ACK or disable dynamic ADD-IP on perimeter SCTP firewalls.'), ('init_cookie_hmac_and_rate_limit_active', 'Perimeter firewalls validate SCTP 4-way INIT/COOKIE-ECHO handshakes with per-source INIT flood rate limits', 'HIGH', 20, 'Enable stateful SCTP inspection with INIT-flood thresholds and strict COOKIE-ECHO validation on signaling border firewalls.'), ('multihoming_peer_ip_allowlist_strict', 'Multi-homed SCTP peer IP lists are explicitly pinned in firewall security profiles (arbitrary secondary IPs rejected)', 'HIGH', 15, 'Pin primary and secondary multi-homed SCTP peer IP addresses in firewall policies so spoofed secondary paths cannot bypass inspection.'), ('sctp_abort_and_ppid_anomaly_siem_logs', 'Unexpected SCTP ABORT floods, unknown PPID payloads, and ASCONF rejections stream to central SIEM', 'MEDIUM', 15, 'Log SCTP protocol anomalies, PPID policy violations, and state-table exhaustion alerts to SIEM/SOC.')]

_DEFAULT_ITEMS = [
    {'name': 'sig-sctp-dtls-border-fw-01', 'platform': 'panos-fortios-f5-sctp-sig', 'cidr': '192.0.2.214/32', 'sctp_dtls_or_ipsec_signaling_encrypted': True, 'sctp_auth_rfc4895_and_asconf_locked': True, 'init_cookie_hmac_and_rate_limit_active': True, 'multihoming_peer_ip_allowlist_strict': True, 'sctp_abort_and_ppid_anomaly_siem_logs': True},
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
        "title": 'Enterprise SCTP-over-DTLS (RFC 6083) Multi-Homed Signaling Firewall & Init-Flood Guard Auditor',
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


@router.post("/api/v1/network/sctp-dtls-signaling-fw-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("sctp_gateways") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/sctp-dtls-signaling-fw-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

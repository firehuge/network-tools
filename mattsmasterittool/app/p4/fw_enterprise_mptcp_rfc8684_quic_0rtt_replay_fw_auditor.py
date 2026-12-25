"""Enterprise Multipath TCP (RFC 8684) & QUIC 0-RTT Replay-Attack Perimeter Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_MPTCP_RFC8684_QUIC_0RTT_REPLAY_SEC = [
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

_STANDARDS = ['RFC 8684 (MPTCP v1)', 'RFC 9000 (QUIC)', 'RFC 8446 (TLS 1.3 0-RTT)', 'NIST SP 800-41r1']

_CHECKS = [('mptcp_option_strip_or_full_proxy_enforced', 'Perimeter NGFWs strip uninspected TCP Option 30 (MPTCP) or terminate subflows in full-proxy mode to prevent IDS evasion', 'CRITICAL', 25, 'Configure NGFW TCP normalization to strip MPTCP Option 30 on untrusted zones unless explicitly terminated by an MPTCP-aware proxy.'), ('quic_0rtt_early_data_replay_blocked', 'Ingress ADCs/WAFs disable QUIC/TLS 1.3 0-RTT early data on non-idempotent POST/PUT/DELETE API endpoints', 'CRITICAL', 25, 'Reject 0-RTT early data for state-changing HTTP methods or enforce single-use strike-register anti-replay tokens across edge nodes.'), ('quic_udp443_fallback_or_decrypted_dpi', 'Outbound enterprise policies either perform QUIC-aware DPI or force controlled TLS 1.3 TCP/443 fallback for inspection', 'HIGH', 20, 'Apply explicit QUIC (UDP/443) application control so unmanaged clients cannot bypass NGFW/SWG TLS inspection and DLP.'), ('quic_initial_amplification_cap_enforced', 'Edge gateways enforce RFC 9000 3x anti-amplification limits and Retry-token validation before allocating QUIC state', 'HIGH', 15, 'Enable QUIC Retry address validation and strict UDP connection-table limits on perimeter load balancers and firewalls.'), ('mptcp_quic_anomaly_siem_logging', 'Stripped MPTCP subflow attempts, 0-RTT replay rejections, and QUIC spin-bit/version anomalies log to central SIEM', 'MEDIUM', 15, 'Forward NGFW TCP-option normalization and ADC 0-RTT rejection logs to SIEM for transport-evasion detection.')]

_DEFAULT_ITEMS = [
    {'name': 'perimeter-ngfw-mptcp-quic-01', 'platform': 'panos-fortios-f5-edge-dpi', 'cidr': '198.51.100.192/32', 'mptcp_option_strip_or_full_proxy_enforced': True, 'quic_0rtt_early_data_replay_blocked': True, 'quic_udp443_fallback_or_decrypted_dpi': True, 'quic_initial_amplification_cap_enforced': True, 'mptcp_quic_anomaly_siem_logging': True},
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
        "title": 'Enterprise Multipath TCP (RFC 8684) & QUIC 0-RTT Replay-Attack Perimeter Firewall Auditor',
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


@router.post("/api/v1/network/mptcp-quic-0rtt-replay-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("edge_firewalls") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/mptcp-quic-0rtt-replay-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

"""Enterprise Utility ICCP / TASE.2 & IEC 60870-5-104 Inter-Control-Center SCADA Firewall Auditor."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ICCP_TASE2_IEC104_SCADA_SEC = [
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

_STANDARDS = ['IEC 62351-3 (TLS)', 'IEC 60870-5-104', 'IEC 60870-6 (ICCP/TASE.2)', 'NERC CIP-005 / CIP-007']

_CHECKS = [('iec62351_3_tls_mtls_enforced', 'IEC 60870-5-104 (TCP/2404) and ICCP/TASE.2 (TCP/102) sessions wrapped in IEC 62351-3 TLS 1.2+/1.3 mTLS', 'CRITICAL', 25, 'Disable cleartext TCP/2404 and TCP/102 SCADA links; enforce IEC 62351-3 mutual TLS with utility PKI certificates.'), ('asdu_dpi_write_command_guarded', 'OT NGFW deep-packet inspection blocks unauthorized IEC 104 control/reset ASDUs from read-only peers', 'CRITICAL', 25, 'Enable protocol-aware OT firewall DPI to permit only read/telemetry ASDUs on monitoring links and block unauthorized write/trip commands.'), ('iccp_blt_least_privilege_strict', 'ICCP Bilateral Tables (BLTs) strictly scope per-partner data objects with zero wildcard control-point exposure', 'HIGH', 20, 'Audit ICCP/TASE.2 Bilateral Tables quarterly to remove unused partner objects and enforce read-only access unless control is contracted.'), ('nerc_cip_esp_dmz_terminated', 'Inter-control-center ICCP links terminate in hardened ESP DMZ proxy servers (no direct EMS/SCADA core routing)', 'HIGH', 15, 'Terminate all external utility ICCP/IEC 104 connections on dedicated DMZ gateway servers separated from the core EMS network.'), ('scada_session_replay_siem', 'Failed TLS handshakes, out-of-sequence IEC 104 frames, and BLT access denials streamed to OT SOC SIEM', 'MEDIUM', 15, 'Forward OT firewall DPI alerts and ICCP gateway audit logs to the OT SIEM for real-time correlation.')]

_DEFAULT_ITEMS = [
    {'name': 'ems-iccp-partner-iso-01', 'platform': 'siemens-spectrum-iccp', 'cidr': '192.0.2.152/32', 'iec62351_3_tls_mtls_enforced': True, 'asdu_dpi_write_command_guarded': True, 'iccp_blt_least_privilege_strict': True, 'nerc_cip_esp_dmz_terminated': True, 'scada_session_replay_siem': True},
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
        "auditor": "ICCP/TASE.2 & IEC 104 SCADA Guard",
        "title": "Enterprise Utility ICCP / TASE.2 & IEC 60870-5-104 Inter-Control-Center SCADA Firewall Auditor",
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


@router.post("/api/v1/network/iccp-tase2-iec104-scada-fw-sec/audit")
async def audit_endpoint(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    items = body.get("scada_links") if isinstance(body, dict) else None
    if items is None and isinstance(body, dict):
        items = body.get("targets")
    result = evaluate_targets(items)
    if request.query_params.get("format") == "md":
        return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")
    return JSONResponse(result)


@router.get("/network/iccp-tase2-iec104-scada-fw-sec.md")
async def audit_markdown_ui(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    result = evaluate_targets(None)
    return PlainTextResponse(render_markdown(result), media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

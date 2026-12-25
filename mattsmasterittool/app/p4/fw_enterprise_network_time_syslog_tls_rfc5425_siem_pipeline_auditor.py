"""Enterprise Firewall Syslog-over-TLS (RFC 5425), Buffer & Silence-Alert Auditor.

Evaluates firewall and router logging pipelines for encrypted Syslog-over-TLS
(RFC 5425) with mTLS, local disk-spooling buffers preventing log loss, NTP/NTS
clock skew <100ms, 100% deny-rule & admin logging, and <15m SIEM log-silence
alerting.
Aligned with RFC 5425, OMB M-21-31 (EL3), and NIST SP 800-53 AU-4/AU-8/AU-9.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SYSLOG_TLS = [
    ("log_pipeline", "Firewall / network syslog forwarding pipeline name", "text"),
    ("collector_stack", "Collector (Cribl Stream, Splunk SC4S, rsyslog-TLS, Panorama Log Collector)", "text"),
    ("rfc5425_mtls_no_udp514", "Syslog forwarded over RFC 5425 TLS/mTLS (zero cleartext UDP/514 over WAN)", "bool"),
    ("local_spool_buffer_enabled", "Persistent local disk queue buffers logs during SIEM collector maintenance", "bool"),
    ("ntp_skew_under_100ms", "All exporters synced to authenticated NTP/NTS within <100ms clock skew", "bool"),
    ("deny_and_admin_100pct_logged", "100% of implicit-deny rules, threat blocks and admin audits logged", "bool"),
    ("siem_silence_alert_15m", "Automated SIEM health alert fires within 15 minutes of exporter silence", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified firewall syslog-TLS & SIEM pipeline findings", "text"),
]

_DEMO_SYSLOG = [
    {
        "log_pipeline": "prod-ngfw-cribl-rfc5425-mtls",
        "collector_stack": "Panorama + Cribl Stream (RFC 5425 mTLS + Disk Spool)",
        "rfc5425_mtls_no_udp514": True,
        "local_spool_buffer_enabled": True,
        "ntp_skew_under_100ms": True,
        "deny_and_admin_100pct_logged": True,
        "siem_silence_alert_15m": True,
    },
    {
        "log_pipeline": "legacy-udp514-unbuffered-fw",
        "collector_stack": "Cleartext UDP/514 Direct to SIEM (No Spool / No Silence Alert)",
        "rfc5425_mtls_no_udp514": False,
        "local_spool_buffer_enabled": False,
        "ntp_skew_under_100ms": False,
        "deny_and_admin_100pct_logged": False,
        "siem_silence_alert_15m": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_fw_syslog_tls_pipeline(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SYSLOG
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("rfc5425_mtls_no_udp514", False):
            risk += 25
            notes.append("Cleartext UDP/514 syslog allows packet loss, eavesdropping and log spoofing")
        if not item.get("deny_and_admin_100pct_logged", False):
            risk += 25
            notes.append("Implicit-deny or admin-audit firewall events missing from log profile")
        if not item.get("local_spool_buffer_enabled", False):
            risk += 20
            notes.append("No persistent disk spool buffer (SIEM restart causes permanent forensic gap)")
        if not item.get("siem_silence_alert_15m", False):
            risk += 15
            notes.append("No <15m SIEM silence alert to detect broken or tampered firewall log forwarders")
        if not item.get("ntp_skew_under_100ms", False):
            risk += 15
            notes.append("Exporter clock skew >100ms degrades cross-device incident-response timelines")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "log_pipeline": str(item.get("log_pipeline", "unknown")),
            "collector_stack": str(item.get("collector_stack", "unknown")),
            "rfc5425_mtls_no_udp514": bool(item.get("rfc5425_mtls_no_udp514", False)),
            "local_spool_buffer_enabled": bool(item.get("local_spool_buffer_enabled", False)),
            "ntp_skew_under_100ms": bool(item.get("ntp_skew_under_100ms", False)),
            "deny_and_admin_100pct_logged": bool(item.get("deny_and_admin_100pct_logged", False)),
            "siem_silence_alert_15m": bool(item.get("siem_silence_alert_15m", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_time_syslog_tls_rfc5425_siem_pipeline_auditor",
        "standards": ["RFC 5425 (Syslog-TLS)", "OMB M-21-31 (EL3)", "NIST SP 800-53 AU-4/AU-8/AU-9"],
        "total_pipelines": len(results),
        "critical_pipelines": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Firewall Syslog-over-TLS (RFC 5425), Buffer & Silence-Alert Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Log Pipelines Audited:** {report['total_pipelines']} ({report['critical_pipelines']} critical)",
        "",
        "| Pipeline | Collector | RFC5425 mTLS | Disk Spool | <100ms NTP | 100% Deny | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['log_pipeline']} | {r['collector_stack']} | "
            f"{'Yes' if r['rfc5425_mtls_no_udp514'] else 'No'} | "
            f"{'Yes' if r['local_spool_buffer_enabled'] else 'No'} | "
            f"{'Yes' if r['ntp_skew_under_100ms'] else 'No'} | "
            f"{'Yes' if r['deny_and_admin_100pct_logged'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/fw-syslog-tls-rfc5425-pipeline/audit")
async def api_audit_syslog_tls(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_fw_syslog_tls_pipeline(body.get("items"))


@router.post("/network/fw-syslog-tls-rfc5425-pipeline.md", response_class=PlainTextResponse)
async def md_audit_syslog_tls(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_fw_syslog_tls_pipeline(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

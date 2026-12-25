"""SIEM / SOAR Log Pipeline & Syslog-over-TLS Ingestion Perimeter Auditor.

Evaluates security telemetry pipelines for RFC 5425 Syslog-over-TLS 1.3/mTLS,
hardened rate-limited DMZ log relays, strict SOAR webhook egress allowlists,
private WORM archive buckets, and silent-feed dead-man heartbeat alerting.
Aligned with NIST SP 800-53 AU-9, OMB M-21-31, and CISA Logging Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SIEM_NET = [
    ("siem_pipeline", "SIEM / SOAR log ingestion pipeline name", "text"),
    ("siem_platform", "Platform (Splunk, Sentinel, Elastic SIEM, Cribl + QRadar)", "text"),
    ("syslog_rfc5425_tls_mtls", "RFC 5425 Syslog-over-TLS 1.3 + mTLS enforced; zero WAN UDP/514", "bool"),
    ("dmz_relay_rate_limited", "DMZ log collectors isolated with flood rate-limiting", "bool"),
    ("soar_egress_allowlisted", "SOAR automation webhook egress restricted to strict API allowlist", "bool"),
    ("worm_archive_private_ep", "Immutable WORM log archive accessed over private VPC endpoint", "bool"),
    ("silent_feed_heartbeat_alert", "Automated dead-man alert fires when any firewall log feed stops", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified SIEM/SOAR log-pipeline findings", "text"),
]

_DEMO_SIEM = [
    {
        "siem_pipeline": "prod-cribl-splunk-tls-mesh",
        "siem_platform": "Cribl Stream + Splunk Enterprise",
        "syslog_rfc5425_tls_mtls": True,
        "dmz_relay_rate_limited": True,
        "soar_egress_allowlisted": True,
        "worm_archive_private_ep": True,
        "silent_feed_heartbeat_alert": True,
    },
    {
        "siem_pipeline": "branch-udp514-cleartext-relay",
        "siem_platform": "Legacy Rsyslog UDP/514",
        "syslog_rfc5425_tls_mtls": False,
        "dmz_relay_rate_limited": False,
        "soar_egress_allowlisted": False,
        "worm_archive_private_ep": False,
        "silent_feed_heartbeat_alert": False,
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


def audit_siem_syslog_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SIEM
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("syslog_rfc5425_tls_mtls", False):
            risk += 30
            notes.append("Cleartext UDP/514 syslog traverses WAN/DMZ without RFC 5425 TLS/mTLS")
        if not item.get("dmz_relay_rate_limited", False):
            risk += 15
            notes.append("Log collectors lack DMZ relay isolation and flood rate-limiting")
        if not item.get("soar_egress_allowlisted", False):
            risk += 20
            notes.append("SOAR automation engine has unrestricted outbound internet egress")
        if not item.get("worm_archive_private_ep", False):
            risk += 15
            notes.append("WORM log archive bucket traverses public internet endpoint")
        if not item.get("silent_feed_heartbeat_alert", False):
            risk += 20
            notes.append("No dead-man alert when firewall/EDR telemetry feeds go silent")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "siem_pipeline": str(item.get("siem_pipeline", "unknown")),
            "siem_platform": str(item.get("siem_platform", "unknown")),
            "syslog_rfc5425_tls_mtls": bool(item.get("syslog_rfc5425_tls_mtls", False)),
            "dmz_relay_rate_limited": bool(item.get("dmz_relay_rate_limited", False)),
            "soar_egress_allowlisted": bool(item.get("soar_egress_allowlisted", False)),
            "worm_archive_private_ep": bool(item.get("worm_archive_private_ep", False)),
            "silent_feed_heartbeat_alert": bool(item.get("silent_feed_heartbeat_alert", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_siem_soar_syslog_tls_ingestion_perimeter_auditor",
        "standards": ["NIST SP 800-53 AU-9", "OMB M-21-31", "CISA Logging Guidance"],
        "total_pipelines": len(results),
        "critical_pipelines": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# SIEM / SOAR Log Pipeline & Syslog-over-TLS Ingestion Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Pipelines Audited:** {report['total_pipelines']} ({report['critical_pipelines']} critical)",
        "",
        "| Pipeline | Platform | TLS/mTLS | DMZ Relay | SOAR List | Heartbeat | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['siem_pipeline']} | {r['siem_platform']} | "
            f"{'Yes' if r['syslog_rfc5425_tls_mtls'] else 'No'} | "
            f"{'Yes' if r['dmz_relay_rate_limited'] else 'No'} | "
            f"{'Yes' if r['soar_egress_allowlisted'] else 'No'} | "
            f"{'Yes' if r['silent_feed_heartbeat_alert'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/siem-syslog-tls-ingestion-perimeter/audit")
async def api_audit_siem_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_siem_syslog_perimeter(body.get("items"))


@router.post("/network/siem-syslog-tls-ingestion-perimeter.md", response_class=PlainTextResponse)
async def md_audit_siem_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_siem_syslog_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

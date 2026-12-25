"""Enterprise Network Telemetry Streaming (gNMI / IPFIX / sFlow) SIEM Pipeline Auditor.

Evaluates network observability & flow-collection pipelines for TLS-encrypted
gNMI/syslog/IPFIX transport (zero plaintext UDP/514 or unauthenticated flow
spoofing), 100% north-south & east-west VRF flow coverage, dead-man switch
alerts on silent log outages or packet drops, 365-day OMB M-21-31 forensic
retention, and SIEM collector-health monitoring.
Aligned with OMB M-21-31 Event Logging & NIST SP 800-92 Log Management.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NET_TELEM = [
    ("telemetry_pipeline_name", "Enterprise network streaming telemetry & flow-collection SIEM pipeline", "text"),
    ("telemetry_stack", "Telemetry Stack (gNMI TLS, IPFIX/DTLS, Syslog RFC 5425 TLS, Cribl/Splunk/Sentinel)", "text"),
    ("tls_encrypted_transport_only", "All gNMI, syslog (RFC 5425) and IPFIX streams use TLS/DTLS (zero plaintext UDP/514)", "bool"),
    ("full_ns_ew_vrf_flow_coverage", "100% of perimeter firewalls and core east-west VRFs export calibrated IPFIX/flow logs", "bool"),
    ("deadman_silent_outage_alerts", "Dead-man switch detects silent firewall log drops or collector queue backpressure in <5m", "bool"),
    ("omb_m2131_365d_retention_met", "Forensic network flow & firewall session logs retained >=365 days (OMB M-21-31 EL3)", "bool"),
    ("collector_health_tamper_siem", "Collector drop-rates, cert expiries and log-pipeline tamper events alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network telemetry streaming & SIEM pipeline findings", "text"),
]

_DEMO_TELEM = [
    {
        "telemetry_pipeline_name": "prod-gnmi-ipfix-rfc5425-cribl-siem",
        "telemetry_stack": "gNMI mTLS + RFC 5425 Syslog TLS + IPFIX (100% VRF + <5m Dead-Man + 365d OMB M-21-31)",
        "tls_encrypted_transport_only": True,
        "full_ns_ew_vrf_flow_coverage": True,
        "deadman_silent_outage_alerts": True,
        "omb_m2131_365d_retention_met": True,
        "collector_health_tamper_siem": True,
    },
    {
        "telemetry_pipeline_name": "legacy-udp514-besteffort-30d-only",
        "telemetry_stack": "Plaintext UDP/514 Syslog (Partial Coverage / No Drop Alerts / 30d Retention)",
        "tls_encrypted_transport_only": False,
        "full_ns_ew_vrf_flow_coverage": False,
        "deadman_silent_outage_alerts": False,
        "omb_m2131_365d_retention_met": False,
        "collector_health_tamper_siem": False,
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


def audit_net_telemetry_gnmi_ipfix_siem(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_TELEM
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("full_ns_ew_vrf_flow_coverage", False):
            risk += 30
            notes.append("Blind spots in firewall/VRF flow collection prevent incident responders from reconstructing breaches")
        if not item.get("tls_encrypted_transport_only", False):
            risk += 25
            notes.append("Plaintext UDP/514 syslog & unauthenticated IPFIX risk silent packet loss, sniffing & log spoofing")
        if not item.get("deadman_silent_outage_alerts", False):
            risk += 20
            notes.append("No dead-man alerting lets broken firewall log forwarders stay dark for weeks undetected")
        if not item.get("omb_m2131_365d_retention_met", False):
            risk += 15
            notes.append("Short (<365d) network flow retention fails OMB M-21-31 & prevents APT dwell-time forensics")
        if not item.get("collector_health_tamper_siem", False):
            risk += 10
            notes.append("Telemetry collector queue-drops and cert expiries not monitored in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "telemetry_pipeline_name": str(item.get("telemetry_pipeline_name", "unknown")),
            "telemetry_stack": str(item.get("telemetry_stack", "unknown")),
            "tls_encrypted_transport_only": bool(item.get("tls_encrypted_transport_only", False)),
            "full_ns_ew_vrf_flow_coverage": bool(item.get("full_ns_ew_vrf_flow_coverage", False)),
            "deadman_silent_outage_alerts": bool(item.get("deadman_silent_outage_alerts", False)),
            "omb_m2131_365d_retention_met": bool(item.get("omb_m2131_365d_retention_met", False)),
            "collector_health_tamper_siem": bool(item.get("collector_health_tamper_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_telemetry_streaming_gnmi_ipfix_sflow_siem_pipeline_auditor",
        "standards": ["OMB M-21-31 Event Logging", "NIST SP 800-92 Log Management"],
        "total_pipelines": len(results),
        "critical_pipelines": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Telemetry Streaming (gNMI / IPFIX / sFlow) SIEM Pipeline Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Pipelines Audited:** {report['total_pipelines']} ({report['critical_pipelines']} critical)",
        "",
        "| Telemetry Pipeline | Stack | TLS Only | 100% VRF | Dead-Man | 365d Ret | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['telemetry_pipeline_name']} | {r['telemetry_stack']} | "
            f"{'Yes' if r['tls_encrypted_transport_only'] else 'No'} | "
            f"{'Yes' if r['full_ns_ew_vrf_flow_coverage'] else 'No'} | "
            f"{'Yes' if r['deadman_silent_outage_alerts'] else 'No'} | "
            f"{'Yes' if r['omb_m2131_365d_retention_met'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-telemetry-gnmi-ipfix-siem-sec/audit")
async def api_audit_net_telem(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_telemetry_gnmi_ipfix_siem(body.get("items"))


@router.post("/network/net-telemetry-gnmi-ipfix-siem-sec.md", response_class=PlainTextResponse)
async def md_audit_net_telem(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_telemetry_gnmi_ipfix_siem(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

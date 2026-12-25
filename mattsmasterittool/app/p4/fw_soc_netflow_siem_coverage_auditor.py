"""SOC Network Telemetry, NetFlow/IPFIX, Syslog TLS & OMB M-21-31 Coverage Auditor.

Audits firewall and core network devices against NIST AU-2/AU-6/AU-9 and
OMB M-21-31 Event Logging Tiers (EL1/EL2/EL3) for:
- Missing encrypted Syslog-over-TLS SIEM forwarding
- Disabled NetFlow/IPFIX east-west & north-south flow telemetry
- Unauthenticated NTP time sync (breaks forensic timeline correlation)
- Insufficient log retention (< 365 days active/cold per M-21-31)
- Missing threat/IPS log forwarding or real-time config-change alerting.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SOC_TELEMETRY = [
    ("devices_evaluated", "Total network/firewall devices audited for SOC telemetry", "int"),
    ("telemetry_score", "SOC telemetry & OMB M-21-31 logging score (0-100)", "int"),
    ("m2131_tier", "Estimated OMB M-21-31 Event Logging maturity tier (EL0/EL1/EL2/EL3)", "text"),
    ("missing_syslog_tls", "Devices lacking encrypted Syslog-over-TLS SIEM forwarding", "int"),
    ("missing_netflow_ipfix", "Devices without NetFlow/IPFIX flow export", "int"),
    ("retention_gaps", "Devices with < 365-day log retention", "int"),
]


def audit_soc_network_telemetry(devices: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(devices or [])
    findings: list[dict[str, Any]] = []
    no_syslog = 0
    no_flow = 0
    ret_gap = 0
    penalties = 0

    for d in items:
        name = str(d.get("name", "unnamed-device"))
        role = str(d.get("role", "firewall")).strip().lower()
        syslog_tls = bool(d.get("syslog_tls_siem", False))
        netflow = bool(d.get("netflow_ipfix_enabled", False))
        ntp_auth = bool(d.get("ntp_authenticated", False))
        retention = int(d.get("log_retention_days", 0))
        threat_logs = bool(d.get("threat_logs_enabled", False))
        cfg_alert = bool(d.get("config_change_alerting", False))

        issues: list[str] = []
        sev = "low"

        if not syslog_tls:
            no_syslog += 1
            penalties += 30
            sev = "critical"
            issues.append("Encrypted Syslog-over-TLS SIEM forwarding not configured")
        if not netflow:
            no_flow += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("NetFlow/IPFIX telemetry export disabled")
        if retention < 365:
            ret_gap += 1
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append(f"Log retention ({retention}d) below 365-day OMB M-21-31 baseline")
        if not ntp_auth:
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("Authenticated NTP (NTS/symmetric key) not enabled")
        if not threat_logs or not cfg_alert:
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append("Threat/IPS logging or real-time config-change alerting missing")

        if issues:
            findings.append({"device": name, "role": role, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    tier = "EL3" if score >= 90 else ("EL2" if score >= 75 else ("EL1" if score >= 55 else "EL0"))
    return {
        "devices_evaluated": len(items),
        "telemetry_score": score,
        "m2131_tier": tier,
        "missing_syslog_tls": no_syslog,
        "missing_netflow_ipfix": no_flow,
        "retention_gaps": ret_gap,
        "findings": findings,
    }


def render_soc_telemetry_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# SOC Network Telemetry, NetFlow/IPFIX & OMB M-21-31 Coverage Audit",
        f"- **Devices Audited:** `{res['devices_evaluated']}` | **Telemetry Score:** `{res['telemetry_score']}/100` | **OMB M-21-31 Tier:** `{res['m2131_tier']}`",
        f"- **Missing Syslog TLS:** `{res['missing_syslog_tls']}` | **Missing NetFlow/IPFIX:** `{res['missing_netflow_ipfix']}` | **Retention <365d:** `{res['retention_gaps']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['device']}`** (`{f['role']}`): {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/soc-netflow-siem-coverage/audit")
async def api_audit_soc_telemetry(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_soc_network_telemetry(body.get("devices"))
    return JSONResponse(res)


@router.post("/network/soc-netflow-siem-coverage/audit.md")
async def ui_audit_soc_telemetry_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_soc_network_telemetry(body.get("devices"))
    return PlainTextResponse(render_soc_telemetry_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

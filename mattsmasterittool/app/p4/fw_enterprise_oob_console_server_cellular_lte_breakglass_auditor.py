"""Enterprise Out-of-Band (OOB) Console Server, Cellular Failover & Break-Glass Auditor.

Evaluates OOB serial console servers (Opengear, Digi, Perle, Avocent) for
isolated OOB management + LTE/5G cellular failover, per-port SSH/MFA + TACACS+
auth (zero raw Telnet/TCP serial ports), full serial session logging, signed
firmware updates, and SIEM OOB-access alerting.
Aligned with NIST SP 800-53 AC-17 / CP-8 and DISA STIG OOB Management.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_OOB_CONSOLE = [
    ("oob_site", "Data-center or branch OOB console server site name", "text"),
    ("console_vendor", "Vendor (Opengear OM2200, Digi Connect IT, Perle IOLAN, Avocent)", "text"),
    ("isolated_oob_plus_lte_failover", "OOB plane isolated from prod LAN with encrypted LTE/5G cellular failover", "bool"),
    ("per_port_ssh_mfa_no_telnet", "Every serial port enforces SSHv2 + TACACS+/MFA (zero raw TCP/Telnet ports)", "bool"),
    ("serial_session_logs_archived", "All console-port keystroke/output transcripts archived immutably to SIEM", "bool"),
    ("firmware_current_zero_default_pw", "Console server firmware patched with zero default vendor passwords", "bool"),
    ("oob_breakglass_alerts_siem", "Every OOB cellular dial-in and serial break-glass login triggers SIEM alert", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified OOB console server & cellular break-glass findings", "text"),
]

_DEMO_OOB = [
    {
        "oob_site": "dc-east-cage4-opengear-om2200",
        "console_vendor": "Opengear OM2248 + IPSec LTE Failover + TACACS+ MFA",
        "isolated_oob_plus_lte_failover": True,
        "per_port_ssh_mfa_no_telnet": True,
        "serial_session_logs_archived": True,
        "firmware_current_zero_default_pw": True,
        "oob_breakglass_alerts_siem": True,
    },
    {
        "oob_site": "legacy-closet-telnet-termserver",
        "console_vendor": "Unpatched Serial Terminal Server (Raw TCP/2001 Open)",
        "isolated_oob_plus_lte_failover": False,
        "per_port_ssh_mfa_no_telnet": False,
        "serial_session_logs_archived": False,
        "firmware_current_zero_default_pw": False,
        "oob_breakglass_alerts_siem": False,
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


def audit_oob_console_breakglass(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_OOB
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("per_port_ssh_mfa_no_telnet", False):
            risk += 30
            notes.append("Serial console ports expose unauthenticated/Telnet raw TCP access")
        if not item.get("isolated_oob_plus_lte_failover", False):
            risk += 25
            notes.append("OOB console shares prod LAN or lacks cellular failover during WAN outage")
        if not item.get("firmware_current_zero_default_pw", False):
            risk += 20
            notes.append("Console server runs outdated firmware or retains default admin credentials")
        if not item.get("serial_session_logs_archived", False):
            risk += 15
            notes.append("Serial break-glass session transcripts not archived for forensic review")
        if not item.get("oob_breakglass_alerts_siem", False):
            risk += 10
            notes.append("OOB cellular failover and serial break-glass logins not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "oob_site": str(item.get("oob_site", "unknown")),
            "console_vendor": str(item.get("console_vendor", "unknown")),
            "isolated_oob_plus_lte_failover": bool(item.get("isolated_oob_plus_lte_failover", False)),
            "per_port_ssh_mfa_no_telnet": bool(item.get("per_port_ssh_mfa_no_telnet", False)),
            "serial_session_logs_archived": bool(item.get("serial_session_logs_archived", False)),
            "firmware_current_zero_default_pw": bool(item.get("firmware_current_zero_default_pw", False)),
            "oob_breakglass_alerts_siem": bool(item.get("oob_breakglass_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_oob_console_server_cellular_lte_breakglass_auditor",
        "standards": ["NIST SP 800-53 AC-17/CP-8", "DISA STIG OOB Management"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Out-of-Band (OOB) Console Server, Cellular Failover & Break-Glass Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **OOB Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| OOB Site | Vendor | OOB+LTE | SSH/MFA | Logs Arch | Patched | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['oob_site']} | {r['console_vendor']} | "
            f"{'Yes' if r['isolated_oob_plus_lte_failover'] else 'No'} | "
            f"{'Yes' if r['per_port_ssh_mfa_no_telnet'] else 'No'} | "
            f"{'Yes' if r['serial_session_logs_archived'] else 'No'} | "
            f"{'Yes' if r['firmware_current_zero_default_pw'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/oob-console-server-lte-breakglass/audit")
async def api_audit_oob_console(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_oob_console_breakglass(body.get("items"))


@router.post("/network/oob-console-server-lte-breakglass.md", response_class=PlainTextResponse)
async def md_audit_oob_console(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_oob_console_breakglass(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

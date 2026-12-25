"""Out-of-Band Server BMC / iDRAC / iLO / IPMI Network Hardening Auditor.

Evaluates data center server BMC/OOB interfaces for dedicated non-routed OOB
VLAN isolation via PAM jump-host, disabled IPMI cipher-0/RAKP hash exposure,
TLS 1.3 Redfish-only management with LDAP/MFA, disabled OS-to-BMC passthrough,
and SIEM alerting on BMC authentication failures.
Aligned with NIST SP 800-53 SC-7 / AC-17 and CISA BMC Hardening Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BMC_OOB = [
    ("oob_zone", "Data center BMC / iDRAC / iLO OOB management zone", "text"),
    ("bmc_platforms", "Platforms (Dell iDRAC9, HPE iLO6, Cisco CIMC, Supermicro IPMI)", "text"),
    ("dedicated_oob_pam_only", "BMCs isolated on dedicated OOB VLAN reachable only from PAM jump-host", "bool"),
    ("ipmi_cipher0_disabled", "Legacy IPMI v1.5/v2.0 UDP/623 and cipher-0 disabled on network", "bool"),
    ("redfish_tls13_mfa_only", "Redfish/Web UI enforces TLS 1.3 + centralized LDAP/MFA auth", "bool"),
    ("os_to_bmc_passthrough_off", "Host OS-to-BMC virtual USB NIC passthrough disabled", "bool"),
    ("bmc_auth_logs_to_siem", "BMC syslog and failed KVM/power-cycle events streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified BMC / OOB network hardening findings", "text"),
]

_DEMO_BMC = [
    {
        "oob_zone": "dc-prod-oob-idrac-ilo-enclave",
        "bmc_platforms": "Dell iDRAC9 + HPE iLO6",
        "dedicated_oob_pam_only": True,
        "ipmi_cipher0_disabled": True,
        "redfish_tls13_mfa_only": True,
        "os_to_bmc_passthrough_off": True,
        "bmc_auth_logs_to_siem": True,
    },
    {
        "oob_zone": "lab-shared-mgmt-ipmi-udp623",
        "bmc_platforms": "Legacy IPMI / Shared LOM",
        "dedicated_oob_pam_only": False,
        "ipmi_cipher0_disabled": False,
        "redfish_tls13_mfa_only": False,
        "os_to_bmc_passthrough_off": False,
        "bmc_auth_logs_to_siem": False,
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


def audit_bmc_oob_hardening(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BMC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dedicated_oob_pam_only", False):
            risk += 30
            notes.append("BMC interfaces reachable from corporate LAN without dedicated OOB VLAN + PAM")
        if not item.get("ipmi_cipher0_disabled", False):
            risk += 25
            notes.append("Legacy IPMI UDP/623 or cipher-0 RAKP hash exposure active")
        if not item.get("redfish_tls13_mfa_only", False):
            risk += 20
            notes.append("BMC web/Redfish interface lacks TLS 1.3 or centralized MFA")
        if not item.get("os_to_bmc_passthrough_off", False):
            risk += 10
            notes.append("Host OS-to-BMC USB NIC passthrough allows local root pivot to BMC")
        if not item.get("bmc_auth_logs_to_siem", False):
            risk += 15
            notes.append("BMC login and virtual-media/KVM audit logs not sent to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "oob_zone": str(item.get("oob_zone", "unknown")),
            "bmc_platforms": str(item.get("bmc_platforms", "unknown")),
            "dedicated_oob_pam_only": bool(item.get("dedicated_oob_pam_only", False)),
            "ipmi_cipher0_disabled": bool(item.get("ipmi_cipher0_disabled", False)),
            "redfish_tls13_mfa_only": bool(item.get("redfish_tls13_mfa_only", False)),
            "os_to_bmc_passthrough_off": bool(item.get("os_to_bmc_passthrough_off", False)),
            "bmc_auth_logs_to_siem": bool(item.get("bmc_auth_logs_to_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_bmc_idrac_ilo_ipmi_oob_hardening_auditor",
        "standards": ["NIST SP 800-53 SC-7 / AC-17", "CISA BMC Hardening"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Out-of-Band Server BMC / iDRAC / iLO / IPMI Network Hardening Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **OOB Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| OOB Zone | Platforms | PAM OOB | No IPMI-0 | Redfish TLS | SIEM | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['oob_zone']} | {r['bmc_platforms']} | "
            f"{'Yes' if r['dedicated_oob_pam_only'] else 'No'} | "
            f"{'Yes' if r['ipmi_cipher0_disabled'] else 'No'} | "
            f"{'Yes' if r['redfish_tls13_mfa_only'] else 'No'} | "
            f"{'Yes' if r['bmc_auth_logs_to_siem'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bmc-idrac-ilo-ipmi-oob-hardening/audit")
async def api_audit_bmc_oob(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_bmc_oob_hardening(body.get("items"))


@router.post("/network/bmc-idrac-ilo-ipmi-oob-hardening.md", response_class=PlainTextResponse)
async def md_audit_bmc_oob(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_bmc_oob_hardening(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

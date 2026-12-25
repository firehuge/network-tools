"""Enterprise Out-of-Band (OOB) Console Server & 5G/LTE Failover Bastion Auditor.

Evaluates enterprise OOB network management planes (Opengear, Digi, Perle) for
strict physical/VRF air-gapping from production data planes, hardware-MFA
FIDO2/PIV + session-recorded SSH/serial bastion access (zero Telnet), monthly
verified 4G/5G cellular failover for ransomware/WAN-cut recovery, encrypted
offline config/firmware vaults, and SIEM OOB-breakglass alerting.
Aligned with NIST SP 800-53 SC-32/AC-17 & CISA Network Infrastructure Guide.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_OOB_BASTION = [
    ("oob_management_site", "Enterprise Out-of-Band (OOB) console server & breakglass bastion site", "text"),
    ("oob_hardware_stack", "OOB Stack (Opengear OM2200, Digi Connect IT 48 + Dual-SIM 5G/LTE + PAM Bastion)", "text"),
    ("oob_physically_vrf_isolated", "OOB management plane physically/VRF isolated from production LAN & AD domain", "bool"),
    ("fido2_mfa_recorded_ssh_serial", "Hardware-MFA (FIDO2/PIV) + full session recording enforced on SSH/serial consoles", "bool"),
    ("cellular_5g_failover_tested", "Dual-carrier 4G/5G cellular OOB failover verified monthly for WAN-cut/ransomware DR", "bool"),
    ("encrypted_offline_cfg_vault", "Encrypted golden configs & signed firmware images staged locally on OOB console vault", "bool"),
    ("oob_breakglass_siem_alerts", "Every OOB console login, breakglass checkout & cellular failover alerts SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Out-of-Band (OOB) console & 5G breakglass bastion findings", "text"),
]

_DEMO_OOB = [
    {
        "oob_management_site": "prod-dc1-opengear-5g-fido2-airgapped",
        "oob_hardware_stack": "Opengear OM2248 + Dual-SIM 5G + Independent IdP FIDO2 Bastion + Encrypted Vault",
        "oob_physically_vrf_isolated": True,
        "fido2_mfa_recorded_ssh_serial": True,
        "cellular_5g_failover_tested": True,
        "encrypted_offline_cfg_vault": True,
        "oob_breakglass_siem_alerts": True,
    },
    {
        "oob_management_site": "legacy-inband-shared-telnet-no-lte",
        "oob_hardware_stack": "In-Band Management on Prod VLAN (Shared Local Admin / No 5G Failover / No Recording)",
        "oob_physically_vrf_isolated": False,
        "fido2_mfa_recorded_ssh_serial": False,
        "cellular_5g_failover_tested": False,
        "encrypted_offline_cfg_vault": False,
        "oob_breakglass_siem_alerts": False,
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


def audit_oob_console_opengear_5g_bastion(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_OOB
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("oob_physically_vrf_isolated", False):
            risk += 30
            notes.append("In-band management on production LAN/AD allows ransomware or attackers to lock out admins during an outage")
        if not item.get("fido2_mfa_recorded_ssh_serial", False):
            risk += 25
            notes.append("Unrecorded shared console passwords without FIDO2/PIV MFA create an untraceable god-mode backdoor")
        if not item.get("cellular_5g_failover_tested", False):
            risk += 20
            notes.append("Untested or absent cellular OOB failover leaves remote DC firewalls unreachable during BGP/WAN outages")
        if not item.get("encrypted_offline_cfg_vault", False):
            risk += 15
            notes.append("No locally staged encrypted golden configs/firmware slows bare-metal firewall recovery after a wipe")
        if not item.get("oob_breakglass_siem_alerts", False):
            risk += 10
            notes.append("OOB breakglass logins and cellular failover transitions not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "oob_management_site": str(item.get("oob_management_site", "unknown")),
            "oob_hardware_stack": str(item.get("oob_hardware_stack", "unknown")),
            "oob_physically_vrf_isolated": bool(item.get("oob_physically_vrf_isolated", False)),
            "fido2_mfa_recorded_ssh_serial": bool(item.get("fido2_mfa_recorded_ssh_serial", False)),
            "cellular_5g_failover_tested": bool(item.get("cellular_5g_failover_tested", False)),
            "encrypted_offline_cfg_vault": bool(item.get("encrypted_offline_cfg_vault", False)),
            "oob_breakglass_siem_alerts": bool(item.get("oob_breakglass_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_out_of_band_oob_cellular_console_bastion_breakglass_auditor",
        "standards": ["NIST SP 800-53 SC-32/AC-17", "CISA Network Infrastructure Guide"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Out-of-Band (OOB) Console Server & 5G/LTE Failover Bastion Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **OOB Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| OOB Site | Stack | Isolated | FIDO2/Rec | 5G Tested | Cfg Vault | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['oob_management_site']} | {r['oob_hardware_stack']} | "
            f"{'Yes' if r['oob_physically_vrf_isolated'] else 'No'} | "
            f"{'Yes' if r['fido2_mfa_recorded_ssh_serial'] else 'No'} | "
            f"{'Yes' if r['cellular_5g_failover_tested'] else 'No'} | "
            f"{'Yes' if r['encrypted_offline_cfg_vault'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/oob-console-opengear-5g-bastion-sec/audit")
async def api_audit_oob_bastion(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_oob_console_opengear_5g_bastion(body.get("items"))


@router.post("/network/oob-console-opengear-5g-bastion-sec.md", response_class=PlainTextResponse)
async def md_audit_oob_bastion(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_oob_console_opengear_5g_bastion(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

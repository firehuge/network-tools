"""Enterprise OOB Console Server & BMC / iDRAC / iLO / IPMI Isolation Auditor.

Evaluates data-center & branch out-of-band planes (Opengear/Avocent consoles,
Dell iDRAC, HPE iLO, Supermicro IPMI) for dedicated air-gapped OOB VRF/LTE
reachable only via MFA jump-host/PAM, IPMI Cipher-0/Telnet/HTTP disabled in
favor of Redfish TLS 1.3 + SSH, unique rotated BMC creds, signed firmware, and SIEM.
Aligned with CISA BMC/OOB Hardening, NIST SP 800-53 SC-7 & DISA BMC STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_OOB_BMC = [
    ("oob_enclave_name", "Enterprise OOB console server or BMC/iDRAC/iLO management enclave", "text"),
    ("oob_stack", "OOB Stack (Opengear + Cellular Failover, Dell iDRAC9, HPE iLO6, Redfish TLS)", "text"),
    ("dedicated_airgapped_oob_vrf", "OOB/BMC interfaces isolated on dedicated VRF reachable only via MFA PAM bastion", "bool"),
    ("ipmi_cipher0_telnet_disabled", "IPMI v1.5/v2.0 Cipher-0, Telnet and HTTP disabled; Redfish TLS 1.3 + SSH only", "bool"),
    ("unique_pam_rotated_bmc_creds", "100% of BMCs use unique PAM-rotated credentials (zero default root/calvin creds)", "bool"),
    ("signed_bmc_fw_vmedia_locked", "Signed BMC firmware verified and remote virtual-media ISO mounting restricted", "bool"),
    ("oob_login_powercycle_siem", "Every OOB console session, BMC login and remote power-cycle alerts SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified OOB console & BMC/iDRAC/iLO/IPMI isolation findings", "text"),
]

_DEMO_OOB = [
    {
        "oob_enclave_name": "dc-prod-opengear-idrac9-oob-vrf",
        "oob_stack": "Opengear LTE + Dell iDRAC9/HPE iLO6 (Isolated OOB VRF + Redfish TLS 1.3 + PAM)",
        "dedicated_airgapped_oob_vrf": True,
        "ipmi_cipher0_telnet_disabled": True,
        "unique_pam_rotated_bmc_creds": True,
        "signed_bmc_fw_vmedia_locked": True,
        "oob_login_powercycle_siem": True,
    },
    {
        "oob_enclave_name": "branch-flat-lan-ipmi-cipher0-default",
        "oob_stack": "Shared Prod-LAN IPMI/iLO (Cipher-0 Open / Default Passwords / Unmonitored Console)",
        "dedicated_airgapped_oob_vrf": False,
        "ipmi_cipher0_telnet_disabled": False,
        "unique_pam_rotated_bmc_creds": False,
        "signed_bmc_fw_vmedia_locked": False,
        "oob_login_powercycle_siem": False,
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


def audit_oob_bmc_idrac_ilo_console(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_OOB
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dedicated_airgapped_oob_vrf", False):
            risk += 30
            notes.append("BMCs/consoles reachable from corp LAN or internet risk bare-metal hypervisor takeover")
        if not item.get("ipmi_cipher0_telnet_disabled", False):
            risk += 25
            notes.append("IPMI Cipher-0 or cleartext Telnet/HTTP enables unauthenticated BMC compromise")
        if not item.get("unique_pam_rotated_bmc_creds", False):
            risk += 20
            notes.append("Default or shared static BMC passwords enable fleet-wide bare-metal wipe")
        if not item.get("signed_bmc_fw_vmedia_locked", False):
            risk += 15
            notes.append("Unsigned BMC firmware or unrestricted virtual-media ISO mounts allow bootkit persistence")
        if not item.get("oob_login_powercycle_siem", False):
            risk += 10
            notes.append("OOB console logins and bare-metal power events not logged to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "oob_enclave_name": str(item.get("oob_enclave_name", "unknown")),
            "oob_stack": str(item.get("oob_stack", "unknown")),
            "dedicated_airgapped_oob_vrf": bool(item.get("dedicated_airgapped_oob_vrf", False)),
            "ipmi_cipher0_telnet_disabled": bool(item.get("ipmi_cipher0_telnet_disabled", False)),
            "unique_pam_rotated_bmc_creds": bool(item.get("unique_pam_rotated_bmc_creds", False)),
            "signed_bmc_fw_vmedia_locked": bool(item.get("signed_bmc_fw_vmedia_locked", False)),
            "oob_login_powercycle_siem": bool(item.get("oob_login_powercycle_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_oob_console_server_bmc_idrac_ilo_ipmi_isolation_auditor",
        "standards": ["CISA BMC/OOB Hardening", "NIST SP 800-53 SC-7", "DISA BMC STIG"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise OOB Console Server & BMC / iDRAC / iLO / IPMI Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **OOB Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| OOB Enclave | Stack | OOB VRF | No Cipher-0 | PAM Creds | Signed FW | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['oob_enclave_name']} | {r['oob_stack']} | "
            f"{'Yes' if r['dedicated_airgapped_oob_vrf'] else 'No'} | "
            f"{'Yes' if r['ipmi_cipher0_telnet_disabled'] else 'No'} | "
            f"{'Yes' if r['unique_pam_rotated_bmc_creds'] else 'No'} | "
            f"{'Yes' if r['signed_bmc_fw_vmedia_locked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/oob-bmc-idrac-ilo-console-sec/audit")
async def api_audit_oob_bmc(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_oob_bmc_idrac_ilo_console(body.get("items"))


@router.post("/network/oob-bmc-idrac-ilo-console-sec.md", response_class=PlainTextResponse)
async def md_audit_oob_bmc(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_oob_bmc_idrac_ilo_console(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

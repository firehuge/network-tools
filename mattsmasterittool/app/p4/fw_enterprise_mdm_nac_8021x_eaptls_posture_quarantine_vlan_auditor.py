"""Enterprise Wired/Wireless 802.1X NAC, EAP-TLS & Posture Quarantine Auditor.

Evaluates campus/branch NAC fabrics (Cisco ISE, Aruba ClearPass, Forescout)
for closed-mode 802.1X EAP-TLS on 100% of wired/wireless edge ports, profiled
MAB with port-security anti-MAC-spoofing, automated MDM/EDR CoA (RFC 5176)
quarantine VLAN enforcement, zero open lobby/conference wall-jacks, and SIEM.
Aligned with NIST SP 800-53 AC-18 / IA-3, IEEE 802.1X & DoD Zero Trust NAC.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NAC_8021X = [
    ("nac_campus_site", "Enterprise campus or branch NAC enforcement site", "text"),
    ("nac_stack", "NAC Stack (Cisco ISE, Aruba ClearPass, Forescout + Intune/Jamf MDM CoA)", "text"),
    ("closed_mode_8021x_eaptls", "Closed-mode 802.1X EAP-TLS cert auth enforced on 100% of access ports (not monitor-only)", "bool"),
    ("mab_profiled_antispoof_strict", "MAB restricted to profiled headless devices with DHCP/HTTP fingerprint anti-spoofing", "bool"),
    ("mdm_edr_posture_coa_quarantine", "Non-compliant/missing-EDR endpoints auto-quarantined via RADIUS CoA (RFC 5176)", "bool"),
    ("zero_open_lobby_wall_jacks", "Zero unauthenticated live Ethernet wall-jacks in lobbies, conference rooms or wiring closets", "bool"),
    ("nac_auth_fail_coa_siem", "802.1X auth failures, MAC-spoof anomalies and CoA quarantines stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified 802.1X NAC, EAP-TLS & posture quarantine findings", "text"),
]

_DEMO_NAC = [
    {
        "nac_campus_site": "hq-campus-cisco-ise-closed-eaptls",
        "nac_stack": "Cisco ISE 3.3 Closed-Mode EAP-TLS + Intune/CrowdStrike CoA Quarantine",
        "closed_mode_8021x_eaptls": True,
        "mab_profiled_antispoof_strict": True,
        "mdm_edr_posture_coa_quarantine": True,
        "zero_open_lobby_wall_jacks": True,
        "nac_auth_fail_coa_siem": True,
    },
    {
        "nac_campus_site": "branch-monitor-mode-open-walljacks",
        "nac_stack": "Open Access Switches (802.1X Monitor-Only / Open Lobby Jacks / No MDM Posture)",
        "closed_mode_8021x_eaptls": False,
        "mab_profiled_antispoof_strict": False,
        "mdm_edr_posture_coa_quarantine": False,
        "zero_open_lobby_wall_jacks": False,
        "nac_auth_fail_coa_siem": False,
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


def audit_nac_8021x_eaptls_posture(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NAC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("closed_mode_8021x_eaptls", False):
            risk += 30
            notes.append("Monitor-mode or missing 802.1X EAP-TLS allows any rogue laptop onto corporate LAN")
        if not item.get("zero_open_lobby_wall_jacks", False):
            risk += 25
            notes.append("Live unauthenticated lobby/conference wall-jacks allow instant physical drop-box implants")
        if not item.get("mdm_edr_posture_coa_quarantine", False):
            risk += 20
            notes.append("Missing MDM/EDR CoA posture quarantine allows compromised/unpatched devices full access")
        if not item.get("mab_profiled_antispoof_strict", False):
            risk += 15
            notes.append("Unprofiled MAB permits trivial MAC-cloning bypass using a printer MAC address")
        if not item.get("nac_auth_fail_coa_siem", False):
            risk += 10
            notes.append("NAC 802.1X failures and rogue-MAC alerts not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "nac_campus_site": str(item.get("nac_campus_site", "unknown")),
            "nac_stack": str(item.get("nac_stack", "unknown")),
            "closed_mode_8021x_eaptls": bool(item.get("closed_mode_8021x_eaptls", False)),
            "mab_profiled_antispoof_strict": bool(item.get("mab_profiled_antispoof_strict", False)),
            "mdm_edr_posture_coa_quarantine": bool(item.get("mdm_edr_posture_coa_quarantine", False)),
            "zero_open_lobby_wall_jacks": bool(item.get("zero_open_lobby_wall_jacks", False)),
            "nac_auth_fail_coa_siem": bool(item.get("nac_auth_fail_coa_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_mdm_nac_8021x_eaptls_posture_quarantine_vlan_auditor",
        "standards": ["NIST SP 800-53 AC-18/IA-3", "IEEE 802.1X", "DoD Zero Trust NAC"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Wired/Wireless 802.1X NAC, EAP-TLS & Posture Quarantine Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **NAC Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| NAC Site | Stack | Closed 802.1X | MAB Anti-Spoof | MDM CoA | No Open Jacks | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['nac_campus_site']} | {r['nac_stack']} | "
            f"{'Yes' if r['closed_mode_8021x_eaptls'] else 'No'} | "
            f"{'Yes' if r['mab_profiled_antispoof_strict'] else 'No'} | "
            f"{'Yes' if r['mdm_edr_posture_coa_quarantine'] else 'No'} | "
            f"{'Yes' if r['zero_open_lobby_wall_jacks'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/nac-8021x-eaptls-posture-quarantine/audit")
async def api_audit_nac_8021x(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_nac_8021x_eaptls_posture(body.get("items"))


@router.post("/network/nac-8021x-eaptls-posture-quarantine.md", response_class=PlainTextResponse)
async def md_audit_nac_8021x(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_nac_8021x_eaptls_posture(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

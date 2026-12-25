"""Enterprise East-West Ransomware Lateral-Movement Containment & Canary Auditor.

Evaluates internal enterprise networks for workstation-to-workstation
SMB/RDP/WinRM/WMI blocking, Tier-0 Active Directory & backup-server
ringfencing (MFA jump-host VLANs), high-interaction internal deception/canary
tripwires, automated <60s NAC/firewall quarantine kill-switches, and SIEM.
Aligned with CISA #StopRansomware Guide & NIST SP 800-207 Zero Trust.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_RANSOM_LAT = [
    ("internal_segment_name", "Enterprise internal network segment or data-center ransomware blast-radius zone", "text"),
    ("containment_stack", "Containment Stack (PVLAN/Host-FW + Tier-0 Ringfence + Network Canaries + SOAR NAC)", "text"),
    ("workstation_p2p_smb_rdp_blocked", "Workstation-to-workstation SMB/RDP/WinRM/WMI blocked via host-FW/PVLAN/microseg", "bool"),
    ("tier0_ad_backup_ringfenced", "Tier-0 Active Directory, hypervisors & backup servers isolated behind MFA jump-hosts", "bool"),
    ("deception_canary_tripwires_live", "Internal SMB/SSH/RDP deception canaries deployed with zero-false-positive SOC triggers", "bool"),
    ("auto_quarantine_killswitch_60s", "Automated SOAR/NAC/firewall host-quarantine kill-switch isolates infected hosts in <60s", "bool"),
    ("lateral_movement_siem_correlated", "East-west port-scans, PsExec/SMB bursts and canary trips correlated in SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified east-west ransomware lateral-movement containment findings", "text"),
]

_DEMO_RANSOM = [
    {
        "internal_segment_name": "prod-corp-zero-trust-ringfenced-canary",
        "containment_stack": "Host-FW + Tier-0 PAW Ringfence + Thinkst/Internal Canaries + Automated NAC Quarantine",
        "workstation_p2p_smb_rdp_blocked": True,
        "tier0_ad_backup_ringfenced": True,
        "deception_canary_tripwires_live": True,
        "auto_quarantine_killswitch_60s": True,
        "lateral_movement_siem_correlated": True,
    },
    {
        "internal_segment_name": "legacy-flat-lan-open-smb-rdp-no-canary",
        "containment_stack": "Flat Enterprise LAN (Open P2P SMB/RDP / Direct Backup Reachability / Manual Isolation)",
        "workstation_p2p_smb_rdp_blocked": False,
        "tier0_ad_backup_ringfenced": False,
        "deception_canary_tripwires_live": False,
        "auto_quarantine_killswitch_60s": False,
        "lateral_movement_siem_correlated": False,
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


def audit_ransomware_lateral_containment_canary(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_RANSOM
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("workstation_p2p_smb_rdp_blocked", False):
            risk += 30
            notes.append("Open workstation-to-workstation SMB/RDP/WinRM enables rapid wormable ransomware spread")
        if not item.get("tier0_ad_backup_ringfenced", False):
            risk += 25
            notes.append("Unringfenced Tier-0 AD, ESXi & backup servers allow ransomware operators to wipe recovery copies")
        if not item.get("auto_quarantine_killswitch_60s", False):
            risk += 20
            notes.append("Manual host isolation is too slow to stop automated 3-minute ransomware encryption waves")
        if not item.get("deception_canary_tripwires_live", False):
            risk += 15
            notes.append("Missing internal network deception canaries misses stealthy pre-ransomware reconnaissance")
        if not item.get("lateral_movement_siem_correlated", False):
            risk += 10
            notes.append("East-west lateral-movement spikes and canary trips not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "internal_segment_name": str(item.get("internal_segment_name", "unknown")),
            "containment_stack": str(item.get("containment_stack", "unknown")),
            "workstation_p2p_smb_rdp_blocked": bool(item.get("workstation_p2p_smb_rdp_blocked", False)),
            "tier0_ad_backup_ringfenced": bool(item.get("tier0_ad_backup_ringfenced", False)),
            "deception_canary_tripwires_live": bool(item.get("deception_canary_tripwires_live", False)),
            "auto_quarantine_killswitch_60s": bool(item.get("auto_quarantine_killswitch_60s", False)),
            "lateral_movement_siem_correlated": bool(item.get("lateral_movement_siem_correlated", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_east_west_ransomware_lateral_movement_canary_auditor",
        "standards": ["CISA #StopRansomware Guide", "NIST SP 800-207 Zero Trust"],
        "total_segments": len(results),
        "critical_segments": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise East-West Ransomware Lateral-Movement Containment & Canary Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Internal Segments Audited:** {report['total_segments']} ({report['critical_segments']} critical)",
        "",
        "| Segment | Stack | No P2P SMB/RDP | Tier-0 Fence | Canaries | <60s Kill | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['internal_segment_name']} | {r['containment_stack']} | "
            f"{'Yes' if r['workstation_p2p_smb_rdp_blocked'] else 'No'} | "
            f"{'Yes' if r['tier0_ad_backup_ringfenced'] else 'No'} | "
            f"{'Yes' if r['deception_canary_tripwires_live'] else 'No'} | "
            f"{'Yes' if r['auto_quarantine_killswitch_60s'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ransomware-lateral-containment-canary/audit")
async def api_audit_ransomware_lat(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ransomware_lateral_containment_canary(body.get("items"))


@router.post("/network/ransomware-lateral-containment-canary.md", response_class=PlainTextResponse)
async def md_audit_ransomware_lat(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ransomware_lateral_containment_canary(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

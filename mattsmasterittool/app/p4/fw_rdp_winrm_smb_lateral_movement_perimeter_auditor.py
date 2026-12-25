"""Windows East-West Lateral Movement (SMB / RDP / WinRM) Perimeter Auditor.

Evaluates internal enterprise VLANs and microsegmentation rules for blocked
workstation-to-workstation SMB/445 and WinRM, PAM-brokered RDP with NLA/TLS,
disabled LLMNR/NBT-NS poisoning broadcasts, mandatory SMBv3 signing/encryption
to Tier-0 servers, and SIEM lateral-movement deny telemetry.
Aligned with NIST SP 800-53 SC-7, CISA StopRansomware, and CIS Controls v8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WIN_LAT = [
    ("segment_name", "Enterprise VLAN or east-west security zone name", "text"),
    ("enforcement_plane", "Plane (Host FW + NGFW, NSX/Illumio, Switch ACL)", "text"),
    ("ws_to_ws_smb_winrm_blocked", "Workstation-to-workstation SMB/445, RPC and WinRM blocked", "bool"),
    ("rdp_pam_nla_only", "RDP restricted to PAM jump-host with NLA + TLS 1.3; zero direct WAN/LAN RDP", "bool"),
    ("llmnr_nbtns_disabled", "LLMNR, NetBIOS-NS and mDNS broadcast spoofing disabled/blocked", "bool"),
    ("smbv3_signing_encryption", "SMBv1 blocked and SMBv3 signing + encryption enforced to Tier-0", "bool"),
    ("lateral_deny_to_siem", "Blocked east-west SMB/RDP/WinRM attempts alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Windows lateral-movement perimeter findings", "text"),
]

_DEMO_WIN_LAT = [
    {
        "segment_name": "corp-workstations-microseg",
        "enforcement_plane": "Illumio + Palo Alto NGFW",
        "ws_to_ws_smb_winrm_blocked": True,
        "rdp_pam_nla_only": True,
        "llmnr_nbtns_disabled": True,
        "smbv3_signing_encryption": True,
        "lateral_deny_to_siem": True,
    },
    {
        "segment_name": "branch-flat-windows-lan",
        "enforcement_plane": "Unsegmented L2 Switch",
        "ws_to_ws_smb_winrm_blocked": False,
        "rdp_pam_nla_only": False,
        "llmnr_nbtns_disabled": False,
        "smbv3_signing_encryption": False,
        "lateral_deny_to_siem": False,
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


def audit_win_lateral_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WIN_LAT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ws_to_ws_smb_winrm_blocked", False):
            risk += 30
            notes.append("Workstation-to-workstation SMB/445 and WinRM lateral movement permitted")
        if not item.get("rdp_pam_nla_only", False):
            risk += 25
            notes.append("Direct RDP allowed without PAM jump-host or NLA/TLS enforcement")
        if not item.get("llmnr_nbtns_disabled", False):
            risk += 15
            notes.append("LLMNR/NetBIOS-NS broadcast name resolution exposes NTLMv2 relay")
        if not item.get("smbv3_signing_encryption", False):
            risk += 15
            notes.append("SMBv1 not blocked or SMBv3 signing/encryption missing on Tier-0 flows")
        if not item.get("lateral_deny_to_siem", False):
            risk += 15
            notes.append("East-west SMB/RDP/WinRM deny logs not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "segment_name": str(item.get("segment_name", "unknown")),
            "enforcement_plane": str(item.get("enforcement_plane", "unknown")),
            "ws_to_ws_smb_winrm_blocked": bool(item.get("ws_to_ws_smb_winrm_blocked", False)),
            "rdp_pam_nla_only": bool(item.get("rdp_pam_nla_only", False)),
            "llmnr_nbtns_disabled": bool(item.get("llmnr_nbtns_disabled", False)),
            "smbv3_signing_encryption": bool(item.get("smbv3_signing_encryption", False)),
            "lateral_deny_to_siem": bool(item.get("lateral_deny_to_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_rdp_winrm_smb_lateral_movement_perimeter_auditor",
        "standards": ["NIST SP 800-53 SC-7", "CISA StopRansomware", "CIS Controls v8"],
        "total_segments": len(results),
        "critical_segments": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Windows East-West Lateral Movement (SMB / RDP / WinRM) Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Segments Audited:** {report['total_segments']} ({report['critical_segments']} critical)",
        "",
        "| Segment | Plane | Block SMB/WinRM | PAM RDP | No LLMNR | SMBv3 Sign | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['segment_name']} | {r['enforcement_plane']} | "
            f"{'Yes' if r['ws_to_ws_smb_winrm_blocked'] else 'No'} | "
            f"{'Yes' if r['rdp_pam_nla_only'] else 'No'} | "
            f"{'Yes' if r['llmnr_nbtns_disabled'] else 'No'} | "
            f"{'Yes' if r['smbv3_signing_encryption'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/win-lateral-smb-rdp-winrm-perimeter/audit")
async def api_audit_win_lat(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_win_lateral_perimeter(body.get("items"))


@router.post("/network/win-lateral-smb-rdp-winrm-perimeter.md", response_class=PlainTextResponse)
async def md_audit_win_lat(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_win_lateral_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

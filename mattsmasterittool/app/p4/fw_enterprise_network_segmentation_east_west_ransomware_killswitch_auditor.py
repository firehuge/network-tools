"""Enterprise East-West Ransomware Containment & Lateral-Killswitch Auditor.

Evaluates internal segmentation for blocking workstation-to-workstation SMB/
RDP/WinRM/RPC lateral movement, strict Tier-0 AD/Hypervisor/Backup isolation,
quarterly-tested automated break-glass containment killswitches, immutable
backup-repo network air-gapping, and SIEM lateral-burst alerting.
Aligned with CISA #StopRansomware Guide, NIST SP 800-207 & CIS Controls v8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_EW_KILLSWITCH = [
    ("enclave_segment", "Enterprise internal campus, server farm or Tier-0 enclave", "text"),
    ("seg_fabric", "Segmentation Fabric (PAN-OS Internal FW, Illumio, Cisco SDA, NSX-T)", "text"),
    ("peer_smb_rdp_winrm_blocked", "Workstation-to-workstation SMB (445), RDP (3389) & WinRM lateral traffic blocked", "bool"),
    ("tier0_ad_hypervisor_isolated", "Tier-0 AD DCs, vCenter/ESXi hypervisors & IAM servers reachable only via PAW/jump", "bool"),
    ("backup_repo_network_airgapped", "Immutable backup repos unreachable from prod/user VLANs (pull-only dedicated mgmt)", "bool"),
    ("breakglass_killswitch_drilled", "Automated break-glass ransomware zone-isolation killswitch pre-staged & drilled quarterly", "bool"),
    ("lateral_scan_bursts_siem", "East-west SMB/RDP scan bursts and Tier-0 boundary denials page SOC via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified east-west ransomware containment & killswitch findings", "text"),
]

_DEMO_EW_KS = [
    {
        "enclave_segment": "prod-tier0-backup-isolated-killswitch",
        "seg_fabric": "PAN-OS Internal Segmentation + Illumio (SMB/RDP Blocked + Air-Gapped Backup)",
        "peer_smb_rdp_winrm_blocked": True,
        "tier0_ad_hypervisor_isolated": True,
        "backup_repo_network_airgapped": True,
        "breakglass_killswitch_drilled": True,
        "lateral_scan_bursts_siem": True,
    },
    {
        "enclave_segment": "flat-corp-vlan-direct-esxi-backup-smb",
        "seg_fabric": "Flat Routed Internal Network (Open Peer SMB/RDP / Backup Repo Reachable from Corp)",
        "peer_smb_rdp_winrm_blocked": False,
        "tier0_ad_hypervisor_isolated": False,
        "backup_repo_network_airgapped": False,
        "breakglass_killswitch_drilled": False,
        "lateral_scan_bursts_siem": False,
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


def audit_ew_ransomware_killswitch(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_EW_KS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("backup_repo_network_airgapped", False):
            risk += 30
            notes.append("Backup storage reachable from prod/user VLANs allows ransomware to wipe recovery copies")
        if not item.get("tier0_ad_hypervisor_isolated", False):
            risk += 25
            notes.append("Tier-0 AD DCs and ESXi/hypervisor mgmt exposed to general server/corp networks")
        if not item.get("peer_smb_rdp_winrm_blocked", False):
            risk += 20
            notes.append("Open workstation-to-workstation SMB/RDP/WinRM enables rapid wormable lateral spread")
        if not item.get("breakglass_killswitch_drilled", False):
            risk += 15
            notes.append("No pre-staged, drilled break-glass network isolation killswitch for active outbreak")
        if not item.get("lateral_scan_bursts_siem", False):
            risk += 10
            notes.append("Internal east-west SMB/RDP scan bursts not alerting SOC via SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "enclave_segment": str(item.get("enclave_segment", "unknown")),
            "seg_fabric": str(item.get("seg_fabric", "unknown")),
            "peer_smb_rdp_winrm_blocked": bool(item.get("peer_smb_rdp_winrm_blocked", False)),
            "tier0_ad_hypervisor_isolated": bool(item.get("tier0_ad_hypervisor_isolated", False)),
            "backup_repo_network_airgapped": bool(item.get("backup_repo_network_airgapped", False)),
            "breakglass_killswitch_drilled": bool(item.get("breakglass_killswitch_drilled", False)),
            "lateral_scan_bursts_siem": bool(item.get("lateral_scan_bursts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_segmentation_east_west_ransomware_killswitch_auditor",
        "standards": ["CISA #StopRansomware Guide", "NIST SP 800-207 (Zero Trust)", "CIS Controls v8"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise East-West Ransomware Containment & Lateral-Killswitch Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| Enclave | Fabric | Peer Blk | Tier-0 Iso | Airgap Bkp | Killswitch | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['enclave_segment']} | {r['seg_fabric']} | "
            f"{'Yes' if r['peer_smb_rdp_winrm_blocked'] else 'No'} | "
            f"{'Yes' if r['tier0_ad_hypervisor_isolated'] else 'No'} | "
            f"{'Yes' if r['backup_repo_network_airgapped'] else 'No'} | "
            f"{'Yes' if r['breakglass_killswitch_drilled'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ew-ransomware-lateral-killswitch/audit")
async def api_audit_ew_killswitch(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ew_ransomware_killswitch(body.get("items"))


@router.post("/network/ew-ransomware-lateral-killswitch.md", response_class=PlainTextResponse)
async def md_audit_ew_killswitch(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ew_ransomware_killswitch(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

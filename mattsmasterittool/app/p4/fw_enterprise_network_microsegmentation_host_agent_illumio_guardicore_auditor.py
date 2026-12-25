"""Enterprise Host-Based Microsegmentation (Illumio / Guardicore) Ringfencing Auditor.

Evaluates workload-level zero-trust microsegmentation fabrics for enforced
ringfencing around Tier-0 AD, ERP & crown-jewel databases, label-based
allowlists blocking peer-to-peer RDP/WinRM/SMB, tamper-protected agents
synced with CMDB/cloud tags, automated ransomware isolation, and SIEM alerts.
Aligned with NIST SP 800-207 Zero Trust & CISA Microsegmentation Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_HOST_MICROSEG = [
    ("microseg_app_group", "Enterprise workload ringfence group (Tier-0 AD, ERP, Crown-Jewel DBs)", "text"),
    ("microseg_platform", "Host Microseg Stack (Illumio Core, Akamai Guardicore, Cisco Secure Workload)", "text"),
    ("enforced_ringfence_not_vis_only", "Crown-jewel workloads in Full Enforcement mode (not permanently stuck in Visibility-Only)", "bool"),
    ("peer_rdp_winrm_smb_blocked", "Label-based allowlist blocks peer-to-peer RDP (3389), WinRM (5985/5986) & SMB (445)", "bool"),
    ("agent_tamper_cmdb_tag_synced", "Workload microseg agents are tamper-protected and auto-labeled from CMDB/cloud tags", "bool"),
    ("one_click_ransomware_quarantine", "Automated SOAR/EDR playbook triggers sub-60s host-level ringfence quarantine on alert", "bool"),
    ("blocked_lateral_flows_siem", "Blocked east-west lateral flow attempts and agent-tamper alerts stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified host-based microsegmentation & ringfencing findings", "text"),
]

_DEMO_MICROSEG = [
    {
        "microseg_app_group": "tier0-ad-erp-illumio-enforced-ringfence",
        "microseg_platform": "Illumio Core Enforced Mode (Zero Peer RDP/SMB + Tamper Lock + SOAR Quarantine)",
        "enforced_ringfence_not_vis_only": True,
        "peer_rdp_winrm_smb_blocked": True,
        "agent_tamper_cmdb_tag_synced": True,
        "one_click_ransomware_quarantine": True,
        "blocked_lateral_flows_siem": True,
    },
    {
        "microseg_app_group": "prod-servers-visibility-only-flat-smb",
        "microseg_platform": "Visibility-Only Agents (Open Peer RDP/SMB/WinRM / Stale Labels / No Quarantine)",
        "enforced_ringfence_not_vis_only": False,
        "peer_rdp_winrm_smb_blocked": False,
        "agent_tamper_cmdb_tag_synced": False,
        "one_click_ransomware_quarantine": False,
        "blocked_lateral_flows_siem": False,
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


def audit_host_microseg_illumio_ringfence(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MICROSEG
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("enforced_ringfence_not_vis_only", False):
            risk += 30
            notes.append("Visibility-only microsegmentation provides zero actual containment during live ransomware spread")
        if not item.get("peer_rdp_winrm_smb_blocked", False):
            risk += 25
            notes.append("Open peer-to-peer RDP/WinRM/SMB inside server VLANs enables rapid lateral encryption")
        if not item.get("one_click_ransomware_quarantine", False):
            risk += 20
            notes.append("Missing automated host-level quarantine delays containment of compromised workloads")
        if not item.get("agent_tamper_cmdb_tag_synced", False):
            risk += 15
            notes.append("Untagged workloads or untampered-unlocked agents create blind-spot policy gaps")
        if not item.get("blocked_lateral_flows_siem", False):
            risk += 10
            notes.append("Blocked east-west lateral probes not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "microseg_app_group": str(item.get("microseg_app_group", "unknown")),
            "microseg_platform": str(item.get("microseg_platform", "unknown")),
            "enforced_ringfence_not_vis_only": bool(item.get("enforced_ringfence_not_vis_only", False)),
            "peer_rdp_winrm_smb_blocked": bool(item.get("peer_rdp_winrm_smb_blocked", False)),
            "agent_tamper_cmdb_tag_synced": bool(item.get("agent_tamper_cmdb_tag_synced", False)),
            "one_click_ransomware_quarantine": bool(item.get("one_click_ransomware_quarantine", False)),
            "blocked_lateral_flows_siem": bool(item.get("blocked_lateral_flows_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_microsegmentation_host_agent_illumio_guardicore_auditor",
        "standards": ["NIST SP 800-207 Zero Trust", "CISA Microsegmentation Guidance"],
        "total_groups": len(results),
        "critical_groups": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Host-Based Microsegmentation (Illumio / Guardicore) Ringfencing Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Workload Groups Audited:** {report['total_groups']} ({report['critical_groups']} critical)",
        "",
        "| Workload Group | Stack | Enforced | No Peer RDP/SMB | Tamper/CMDB | Auto-Quarantine | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['microseg_app_group']} | {r['microseg_platform']} | "
            f"{'Yes' if r['enforced_ringfence_not_vis_only'] else 'No'} | "
            f"{'Yes' if r['peer_rdp_winrm_smb_blocked'] else 'No'} | "
            f"{'Yes' if r['agent_tamper_cmdb_tag_synced'] else 'No'} | "
            f"{'Yes' if r['one_click_ransomware_quarantine'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/host-microseg-illumio-ringfence-sec/audit")
async def api_audit_host_microseg(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_host_microseg_illumio_ringfence(body.get("items"))


@router.post("/network/host-microseg-illumio-ringfence-sec.md", response_class=PlainTextResponse)
async def md_audit_host_microseg(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_host_microseg_illumio_ringfence(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

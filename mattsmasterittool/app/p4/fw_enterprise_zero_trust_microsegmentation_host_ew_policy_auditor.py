"""Enterprise Zero-Trust East-West Host Microsegmentation Policy Auditor.

Evaluates host-based microsegmentation platforms (Illumio Core, Akamai
Guardicore, VMware NSX DFW, Cisco Secure Workload) for enforce-mode ring-fencing,
blocked tier-skipping (Web->DB), blocked peer-to-peer lateral ports (SMB/WinRM/
SSH/RDP), CMDB label-driven policy sync, and SIEM blocked-flow telemetry.
Aligned with NIST SP 800-207 (Zero Trust) and CISA ZTMM 2.0 Network Pillar.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MICROSEG_EW = [
    ("app_ringfence", "Application ring-fence or workload environment", "text"),
    ("microseg_platform", "Platform (Illumio Core, Akamai Guardicore, VMware NSX DFW, Cisco Tetration)", "text"),
    ("enforce_mode_active", "Ring-fence runs in active enforce mode (not visibility/monitor-only)", "bool"),
    ("tier_skipping_blocked", "Strict tier policy blocks Web->DB direct and Dev->Prod cross-env flows", "bool"),
    ("peer_lateral_ports_denied", "Host-to-host peer SMB/445, WinRM/5985, WMI/135 and RDP/3389 denied", "bool"),
    ("cmdb_label_policy_synced", "Dynamic workload labels synced automatically from CMDB/orchestrator", "bool"),
    ("ew_denied_flows_siem", "Blocked east-west microsegmentation flow attempts alerted in SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified east-west host microsegmentation findings", "text"),
]

_DEMO_MICROSEG = [
    {
        "app_ringfence": "prod-erp-crown-jewel-ringfence",
        "microseg_platform": "Illumio Core Full Enforcement",
        "enforce_mode_active": True,
        "tier_skipping_blocked": True,
        "peer_lateral_ports_denied": True,
        "cmdb_label_policy_synced": True,
        "ew_denied_flows_siem": True,
    },
    {
        "app_ringfence": "legacy-flat-server-vlan-monitor",
        "microseg_platform": "Visibility-Only Agent (No Blocking)",
        "enforce_mode_active": False,
        "tier_skipping_blocked": False,
        "peer_lateral_ports_denied": False,
        "cmdb_label_policy_synced": False,
        "ew_denied_flows_siem": False,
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


def audit_zt_microsegmentation_ew(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MICROSEG
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("enforce_mode_active", False):
            risk += 30
            notes.append("Microsegmentation stuck in visibility-only mode with zero active blocking")
        if not item.get("tier_skipping_blocked", False):
            risk += 25
            notes.append("East-west policy allows tier-skipping (Web->DB) or Dev->Prod traffic")
        if not item.get("peer_lateral_ports_denied", False):
            risk += 20
            notes.append("Peer-to-peer SMB/WinRM/RDP lateral movement ports remain open inside VLAN")
        if not item.get("cmdb_label_policy_synced", False):
            risk += 15
            notes.append("Workload microsegmentation labels not synced with CMDB/cloud tags")
        if not item.get("ew_denied_flows_siem", False):
            risk += 10
            notes.append("Blocked east-west lateral flow alerts not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "app_ringfence": str(item.get("app_ringfence", "unknown")),
            "microseg_platform": str(item.get("microseg_platform", "unknown")),
            "enforce_mode_active": bool(item.get("enforce_mode_active", False)),
            "tier_skipping_blocked": bool(item.get("tier_skipping_blocked", False)),
            "peer_lateral_ports_denied": bool(item.get("peer_lateral_ports_denied", False)),
            "cmdb_label_policy_synced": bool(item.get("cmdb_label_policy_synced", False)),
            "ew_denied_flows_siem": bool(item.get("ew_denied_flows_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_zero_trust_microsegmentation_host_ew_policy_auditor",
        "standards": ["NIST SP 800-207", "CISA ZTMM 2.0 Network Pillar"],
        "total_ringfences": len(results),
        "critical_ringfences": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Zero-Trust East-West Host Microsegmentation Policy Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Ring-Fences Audited:** {report['total_ringfences']} ({report['critical_ringfences']} critical)",
        "",
        "| Ring-Fence | Platform | Enforce | No Tier-Skip | No Peer Lat | CMDB Sync | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['app_ringfence']} | {r['microseg_platform']} | "
            f"{'Yes' if r['enforce_mode_active'] else 'No'} | "
            f"{'Yes' if r['tier_skipping_blocked'] else 'No'} | "
            f"{'Yes' if r['peer_lateral_ports_denied'] else 'No'} | "
            f"{'Yes' if r['cmdb_label_policy_synced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/zt-microsegmentation-host-ew-policy/audit")
async def api_audit_microseg_ew(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_zt_microsegmentation_ew(body.get("items"))


@router.post("/network/zt-microsegmentation-host-ew-policy.md", response_class=PlainTextResponse)
async def md_audit_microseg_ew(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_zt_microsegmentation_ew(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

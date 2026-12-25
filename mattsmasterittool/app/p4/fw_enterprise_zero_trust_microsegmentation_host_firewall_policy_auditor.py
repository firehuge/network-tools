"""Enterprise Zero-Trust Host Microsegmentation & Workload Firewall Policy Auditor.

Evaluates microsegmentation platforms (Illumio Core, Akamai Guardicore,
Cisco Secure Workload, VMware NSX DFW) for enforcement-mode ring-fencing of
Tier-0 AD/DB assets, default-deny east-west SMB/RDP/WinRM lateral movement,
CMDB label-driven policy sync, zero stale rules, and SIEM lateral-block alerts.
Aligned with NIST SP 800-207 (Zero Trust Architecture) and CISA ZTMM v2.0.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_ZT_MICROSEG = [
    ("workload_enclave", "Enterprise workload enclave or Tier-0 application ring", "text"),
    ("microseg_platform", "Platform (Illumio Core, Akamai Guardicore, Cisco Secure Workload, NSX DFW)", "text"),
    ("tier0_enforced_not_monitor", "Tier-0 AD, PKI and database workloads in Full Enforcement mode (not Visibility-Only)", "bool"),
    ("east_west_smb_rdp_blocked", "East-west lateral SMB (445), RDP (3389) and WinRM blocked between peer workloads", "bool"),
    ("cmdb_label_policy_synced", "Workload security policies dynamically driven by CMDB app/env/tier labels", "bool"),
    ("agent_health_above_98pct", "Microsegmentation host agent coverage & policy sync health above 98%", "bool"),
    ("lateral_block_alerts_siem", "Blocked east-west lateral movement attempts trigger real-time SOC SIEM alerts", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified zero-trust microsegmentation & workload firewall findings", "text"),
]

_DEMO_MICROSEG = [
    {
        "workload_enclave": "tier0-ad-pki-payments-ring",
        "microseg_platform": "Illumio Core Full Enforcement + CMDB Label Sync",
        "tier0_enforced_not_monitor": True,
        "east_west_smb_rdp_blocked": True,
        "cmdb_label_policy_synced": True,
        "agent_health_above_98pct": True,
        "lateral_block_alerts_siem": True,
    },
    {
        "workload_enclave": "flat-server-vlan-visibility-only",
        "microseg_platform": "Monitor-Only Host Firewall (Unrestricted East-West SMB/RDP)",
        "tier0_enforced_not_monitor": False,
        "east_west_smb_rdp_blocked": False,
        "cmdb_label_policy_synced": False,
        "agent_health_above_98pct": False,
        "lateral_block_alerts_siem": False,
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


def audit_zt_microseg_host_fw(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MICROSEG
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tier0_enforced_not_monitor", False):
            risk += 30
            notes.append("Tier-0 workloads stuck in Visibility/Alert-Only mode (ransomware not blocked)")
        if not item.get("east_west_smb_rdp_blocked", False):
            risk += 25
            notes.append("Unrestricted east-west SMB/RDP/WinRM enables rapid lateral movement")
        if not item.get("cmdb_label_policy_synced", False):
            risk += 20
            notes.append("Static IP host rules drift out of sync without CMDB label automation")
        if not item.get("agent_health_above_98pct", False):
            risk += 15
            notes.append("Microsegmentation agent coverage below 98% leaves unprotected blind spots")
        if not item.get("lateral_block_alerts_siem", False):
            risk += 10
            notes.append("East-west microsegmentation blocks not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "workload_enclave": str(item.get("workload_enclave", "unknown")),
            "microseg_platform": str(item.get("microseg_platform", "unknown")),
            "tier0_enforced_not_monitor": bool(item.get("tier0_enforced_not_monitor", False)),
            "east_west_smb_rdp_blocked": bool(item.get("east_west_smb_rdp_blocked", False)),
            "cmdb_label_policy_synced": bool(item.get("cmdb_label_policy_synced", False)),
            "agent_health_above_98pct": bool(item.get("agent_health_above_98pct", False)),
            "lateral_block_alerts_siem": bool(item.get("lateral_block_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_zero_trust_microsegmentation_host_firewall_policy_auditor",
        "standards": ["NIST SP 800-207 (Zero Trust)", "CISA ZTMM v2.0"],
        "total_enclaves": len(results),
        "critical_enclaves": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Zero-Trust Host Microsegmentation & Workload Firewall Policy Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Workload Enclaves Audited:** {report['total_enclaves']} ({report['critical_enclaves']} critical)",
        "",
        "| Workload Enclave | Platform | Enforced | No SMB/RDP | CMDB Sync | Agent >98% | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['workload_enclave']} | {r['microseg_platform']} | "
            f"{'Yes' if r['tier0_enforced_not_monitor'] else 'No'} | "
            f"{'Yes' if r['east_west_smb_rdp_blocked'] else 'No'} | "
            f"{'Yes' if r['cmdb_label_policy_synced'] else 'No'} | "
            f"{'Yes' if r['agent_health_above_98pct'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/zt-microseg-host-fw-policy/audit")
async def api_audit_zt_microseg(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_zt_microseg_host_fw(body.get("items"))


@router.post("/network/zt-microseg-host-fw-policy.md", response_class=PlainTextResponse)
async def md_audit_zt_microseg(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_zt_microseg_host_fw(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

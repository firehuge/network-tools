"""Enterprise Edge NAT / PAT Port-Exhaustion, Hairpin & Shadow-DNAT Exposure Auditor.

Evaluates perimeter NAT/PAT translation tables (PAN-OS, FortiGate, F5 CGNAT,
Cisco FTD) for zero unapproved 1:1 DNAT exposing internal RDP/SSH/DB ports,
outbound PAT pool utilization <75% (preventing port exhaustion outages),
RFC 6302 NAT translation logging, zero orphaned DNAT rules, and SIEM alerts.
Aligned with RFC 6302 (NAT Logging), NIST SP 800-53 SC-7 & CIS Controls v8.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NAT_PAT = [
    ("nat_edge_gateway", "Enterprise perimeter NAT/PAT firewall or CGNAT gateway name", "text"),
    ("fw_platform", "Gateway Platform (PAN-OS DIPP, FortiGate IP Pool, F5 CGNAT, Cisco FTD)", "text"),
    ("zero_unapproved_dnat_mgmt_ports", "Zero 1:1 static DNAT / port-forwards expose internal RDP/SSH/SMB/DB to internet", "bool"),
    ("pat_pool_utilization_under_75pct", "Outbound PAT/DIPP ephemeral port-pool peak utilization remains below 75%", "bool"),
    ("rfc6302_nat_logs_retained_siem", "RFC 6302 NAT translation logs (src IP/port, xlate IP/port, UTC) archived in SIEM", "bool"),
    ("zero_orphaned_stale_dnat_rules", "Zero stale/orphaned DNAT rules point to decommissioned or reassigned internal IPs", "bool"),
    ("pat_exhaustion_alerts_siem", "PAT port-allocation failures and new DNAT rule commits alert SOC/NOC via SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NAT/PAT port-exhaustion & shadow-DNAT exposure findings", "text"),
]

_DEMO_NAT = [
    {
        "nat_edge_gateway": "dc-edge-pa440-dipp-nat-01",
        "fw_platform": "Palo Alto PAN-OS DIPP Pool (38% Peak Util + RFC 6302 SIEM Logs)",
        "zero_unapproved_dnat_mgmt_ports": True,
        "pat_pool_utilization_under_75pct": True,
        "rfc6302_nat_logs_retained_siem": True,
        "zero_orphaned_stale_dnat_rules": True,
        "pat_exhaustion_alerts_siem": True,
    },
    {
        "nat_edge_gateway": "branch-legacy-single-ip-pat-96pct",
        "fw_platform": "Single-IP Outbound PAT (96% Exhausted + Orphaned RDP 3389 DNAT)",
        "zero_unapproved_dnat_mgmt_ports": False,
        "pat_pool_utilization_under_75pct": False,
        "rfc6302_nat_logs_retained_siem": False,
        "zero_orphaned_stale_dnat_rules": False,
        "pat_exhaustion_alerts_siem": False,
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


def audit_fw_nat_pat_exhaustion_dnat(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NAT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_unapproved_dnat_mgmt_ports", False):
            risk += 35
            notes.append("Unapproved 1:1 DNAT exposes internal RDP/SSH/DB management ports directly to internet")
        if not item.get("pat_pool_utilization_under_75pct", False):
            risk += 25
            notes.append("Outbound PAT port pool >75% risks imminent connection drops and internet outage")
        if not item.get("zero_orphaned_stale_dnat_rules", False):
            risk += 15
            notes.append("Orphaned DNAT rules pointing to recycled DHCP/server IPs risk accidental exposure")
        if not item.get("rfc6302_nat_logs_retained_siem", False):
            risk += 15
            notes.append("Missing RFC 6302 NAT translation logs breaks incident attribution behind shared public IPs")
        if not item.get("pat_exhaustion_alerts_siem", False):
            risk += 10
            notes.append("PAT exhaustion errors and new DNAT rule commits not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "nat_edge_gateway": str(item.get("nat_edge_gateway", "unknown")),
            "fw_platform": str(item.get("fw_platform", "unknown")),
            "zero_unapproved_dnat_mgmt_ports": bool(item.get("zero_unapproved_dnat_mgmt_ports", False)),
            "pat_pool_utilization_under_75pct": bool(item.get("pat_pool_utilization_under_75pct", False)),
            "rfc6302_nat_logs_retained_siem": bool(item.get("rfc6302_nat_logs_retained_siem", False)),
            "zero_orphaned_stale_dnat_rules": bool(item.get("zero_orphaned_stale_dnat_rules", False)),
            "pat_exhaustion_alerts_siem": bool(item.get("pat_exhaustion_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_firewall_nat_pat_port_exhaustion_hairpin_exposure_auditor",
        "standards": ["RFC 6302 (NAT Logging)", "NIST SP 800-53 SC-7", "CIS Controls v8"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Edge NAT / PAT Port-Exhaustion, Hairpin & Shadow-DNAT Exposure Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **NAT Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| NAT Gateway | Platform | No Bad DNAT | PAT <75% | RFC6302 | No Orphan | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['nat_edge_gateway']} | {r['fw_platform']} | "
            f"{'Yes' if r['zero_unapproved_dnat_mgmt_ports'] else 'No'} | "
            f"{'Yes' if r['pat_pool_utilization_under_75pct'] else 'No'} | "
            f"{'Yes' if r['rfc6302_nat_logs_retained_siem'] else 'No'} | "
            f"{'Yes' if r['zero_orphaned_stale_dnat_rules'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/fw-nat-pat-exhaustion-dnat-audit/audit")
async def api_audit_nat_pat(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_fw_nat_pat_exhaustion_dnat(body.get("items"))


@router.post("/network/fw-nat-pat-exhaustion-dnat-audit.md", response_class=PlainTextResponse)
async def md_audit_nat_pat(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_fw_nat_pat_exhaustion_dnat(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

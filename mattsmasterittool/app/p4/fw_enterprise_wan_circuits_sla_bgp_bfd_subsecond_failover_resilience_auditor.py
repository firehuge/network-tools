"""Enterprise Dual-Carrier WAN Diversity, BFD Sub-Second Failover & Symmetry Auditor.

Evaluates enterprise WAN edges for physical dual-carrier last-mile diversity
(zero shared conduit/LEC SPOF), BFD sub-second BGP/OSPF failover, symmetric
stateful-firewall routing (preventing asymmetric drops), quarterly live
failover drills with verified RTO, and SIEM carrier-brownout/BFD-flap alerts.
Aligned with NIST SP 800-53 CP-8 (Telecom Continuity) & Uptime Tier III/IV.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WAN_BFD = [
    ("wan_edge_site", "Enterprise data-center or critical campus WAN edge site", "text"),
    ("wan_edge_stack", "WAN Edge Stack (Dual-Carrier BGP+BFD, PAN-OS/FortiGate SD-WAN, IOS-XE)", "text"),
    ("physical_dual_carrier_diverse", "Dual ISP/MPLS circuits use physically diverse last-mile conduits & independent carriers", "bool"),
    ("bfd_subsecond_failover_enabled", "BFD (RFC 5880) enabled on BGP/OSPF/static-route WAN peers for sub-second failover", "bool"),
    ("symmetric_stateful_fw_routing", "Ingress and egress paths maintain strict symmetry across stateful NGFW clusters", "bool"),
    ("quarterly_failover_drill_passed", "Live WAN carrier-cut failover drill executed and passed RTO target within 90 days", "bool"),
    ("bfd_flap_brownout_alerts_siem", "BFD session drops, optical power degradation and packet-loss brownouts alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified WAN circuit diversity, BFD failover & routing-symmetry findings", "text"),
]

_DEMO_WAN_BFD = [
    {
        "wan_edge_site": "dc1-dual-carrier-bfd-symmetric-edge",
        "wan_edge_stack": "Dual Diverse Fiber Carriers + BGP/BFD 300ms + Active-Passive PAN-OS HA",
        "physical_dual_carrier_diverse": True,
        "bfd_subsecond_failover_enabled": True,
        "symmetric_stateful_fw_routing": True,
        "quarterly_failover_drill_passed": True,
        "bfd_flap_brownout_alerts_siem": True,
    },
    {
        "wan_edge_site": "hq-shared-conduit-no-bfd-asymmetric",
        "wan_edge_stack": "Same-LEC Resold Circuits (90s BGP Hold Timer / Asymmetric FW Drops / Untested)",
        "physical_dual_carrier_diverse": False,
        "bfd_subsecond_failover_enabled": False,
        "symmetric_stateful_fw_routing": False,
        "quarterly_failover_drill_passed": False,
        "bfd_flap_brownout_alerts_siem": False,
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


def audit_wan_dual_carrier_bfd_failover(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WAN_BFD
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("physical_dual_carrier_diverse", False):
            risk += 30
            notes.append("Shared conduit or resold single-LEC last mile causes single fiber cut to down both WAN links")
        if not item.get("bfd_subsecond_failover_enabled", False):
            risk += 25
            notes.append("Missing BFD leaves 90-180s BGP hold-timer blackholes dropping VoIP/ERP sessions on fiber faults")
        if not item.get("symmetric_stateful_fw_routing", False):
            risk += 20
            notes.append("Asymmetric WAN routing causes stateful firewalls to drop legitimate TCP/TLS flows")
        if not item.get("quarterly_failover_drill_passed", False):
            risk += 15
            notes.append("Untested WAN failover hides stale NAT/BGP prepends until a real carrier outage occurs")
        if not item.get("bfd_flap_brownout_alerts_siem", False):
            risk += 10
            notes.append("WAN BFD flaps and optical/brownout degradation not alerting NOC/SOC via SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "wan_edge_site": str(item.get("wan_edge_site", "unknown")),
            "wan_edge_stack": str(item.get("wan_edge_stack", "unknown")),
            "physical_dual_carrier_diverse": bool(item.get("physical_dual_carrier_diverse", False)),
            "bfd_subsecond_failover_enabled": bool(item.get("bfd_subsecond_failover_enabled", False)),
            "symmetric_stateful_fw_routing": bool(item.get("symmetric_stateful_fw_routing", False)),
            "quarterly_failover_drill_passed": bool(item.get("quarterly_failover_drill_passed", False)),
            "bfd_flap_brownout_alerts_siem": bool(item.get("bfd_flap_brownout_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_wan_circuits_sla_bgp_bfd_subsecond_failover_resilience_auditor",
        "standards": ["RFC 5880 (BFD)", "NIST SP 800-53 CP-8 (Telecom Continuity)"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Dual-Carrier WAN Diversity, BFD Sub-Second Failover & Symmetry Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **WAN Edge Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| WAN Site | Edge Stack | Diverse Fiber | BFD <1s | Symmetric | Drill <=90d | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['wan_edge_site']} | {r['wan_edge_stack']} | "
            f"{'Yes' if r['physical_dual_carrier_diverse'] else 'No'} | "
            f"{'Yes' if r['bfd_subsecond_failover_enabled'] else 'No'} | "
            f"{'Yes' if r['symmetric_stateful_fw_routing'] else 'No'} | "
            f"{'Yes' if r['quarterly_failover_drill_passed'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/wan-dual-carrier-bfd-failover-sec/audit")
async def api_audit_wan_bfd(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_wan_dual_carrier_bfd_failover(body.get("items"))


@router.post("/network/wan-dual-carrier-bfd-failover-sec.md", response_class=PlainTextResponse)
async def md_audit_wan_bfd(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_wan_dual_carrier_bfd_failover(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

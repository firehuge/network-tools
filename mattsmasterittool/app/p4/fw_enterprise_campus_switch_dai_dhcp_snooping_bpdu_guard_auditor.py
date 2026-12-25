"""Enterprise Campus L2 Switch Hardening (DHCP Snooping, DAI & BPDU Guard) Auditor.

Evaluates campus access switches (Cisco Catalyst 9K, Arista, Juniper EX, Aruba
CX) for DHCP Snooping + Dynamic ARP Inspection (DAI) across user VLANs, BPDU
Guard + Root Guard on access ports, unused ports administratively shutdown in
blackhole VLAN, broadcast storm-control, and SIEM L2-violation alerting.
Aligned with DISA STIG L2 Switch, CIS Network Benchmarks, and NIST SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_L2_SWITCH = [
    ("switch_closet", "Campus access switch stack or IDF closet identifier", "text"),
    ("switch_vendor", "Vendor (Cisco Catalyst 9300, Arista 720XP, Juniper EX4400, Aruba CX)", "text"),
    ("dhcp_snooping_and_dai", "DHCP Snooping + Dynamic ARP Inspection (DAI) active on all user VLANs", "bool"),
    ("bpdu_and_root_guard", "STP BPDU Guard enforced on all edge ports; Root Guard on distribution uplinks", "bool"),
    ("unused_ports_shutdown_blackhole", "Unused access ports are admin-down and parked in dead blackhole VLAN", "bool"),
    ("storm_control_caps_active", "Broadcast, multicast and unknown-unicast storm-control thresholds active", "bool"),
    ("l2_violations_streamed_siem", "ARP-spoof, rogue-DHCP and BPDU-guard err-disable traps streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified campus L2 switch hardening findings", "text"),
]

_DEMO_L2 = [
    {
        "switch_closet": "hq-bldg1-idf2-cat9300-stack",
        "switch_vendor": "Cisco Catalyst 9300 IOS-XE 17.12",
        "dhcp_snooping_and_dai": True,
        "bpdu_and_root_guard": True,
        "unused_ports_shutdown_blackhole": True,
        "storm_control_caps_active": True,
        "l2_violations_streamed_siem": True,
    },
    {
        "switch_closet": "branch-unhardened-l2-switch",
        "switch_vendor": "Default-Config Access Switch (VLAN 1 Open)",
        "dhcp_snooping_and_dai": False,
        "bpdu_and_root_guard": False,
        "unused_ports_shutdown_blackhole": False,
        "storm_control_caps_active": False,
        "l2_violations_streamed_siem": False,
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


def audit_campus_l2_switch_hardening(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_L2
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dhcp_snooping_and_dai", False):
            risk += 30
            notes.append("Missing DHCP Snooping / DAI (rogue-DHCP & ARP-spoofing MITM risk)")
        if not item.get("bpdu_and_root_guard", False):
            risk += 20
            notes.append("Edge ports lack BPDU Guard / Root Guard (STP root-bridge hijack risk)")
        if not item.get("unused_ports_shutdown_blackhole", False):
            risk += 20
            notes.append("Unused switch jacks remain active on production VLANs (walk-up plug risk)")
        if not item.get("storm_control_caps_active", False):
            risk += 15
            notes.append("No broadcast/multicast storm-control caps against L2 flooding DoS")
        if not item.get("l2_violations_streamed_siem", False):
            risk += 15
            notes.append("DAI drops and BPDU-guard err-disable traps not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "switch_closet": str(item.get("switch_closet", "unknown")),
            "switch_vendor": str(item.get("switch_vendor", "unknown")),
            "dhcp_snooping_and_dai": bool(item.get("dhcp_snooping_and_dai", False)),
            "bpdu_and_root_guard": bool(item.get("bpdu_and_root_guard", False)),
            "unused_ports_shutdown_blackhole": bool(item.get("unused_ports_shutdown_blackhole", False)),
            "storm_control_caps_active": bool(item.get("storm_control_caps_active", False)),
            "l2_violations_streamed_siem": bool(item.get("l2_violations_streamed_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_campus_switch_dai_dhcp_snooping_bpdu_guard_auditor",
        "standards": ["DISA STIG L2 Switch", "CIS Network Benchmarks", "NIST SP 800-53 SC-7"],
        "total_closets": len(results),
        "critical_closets": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Campus L2 Switch Hardening (DHCP Snooping, DAI & BPDU Guard) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Switch Closets Audited:** {report['total_closets']} ({report['critical_closets']} critical)",
        "",
        "| Closet | Vendor | Snooping/DAI | BPDU/Root | Shutdown Unused | Storm Ctrl | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['switch_closet']} | {r['switch_vendor']} | "
            f"{'Yes' if r['dhcp_snooping_and_dai'] else 'No'} | "
            f"{'Yes' if r['bpdu_and_root_guard'] else 'No'} | "
            f"{'Yes' if r['unused_ports_shutdown_blackhole'] else 'No'} | "
            f"{'Yes' if r['storm_control_caps_active'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/campus-l2-dai-dhcp-snooping-bpdu-guard/audit")
async def api_audit_campus_l2(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_campus_l2_switch_hardening(body.get("items"))


@router.post("/network/campus-l2-dai-dhcp-snooping-bpdu-guard.md", response_class=PlainTextResponse)
async def md_audit_campus_l2(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_campus_l2_switch_hardening(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

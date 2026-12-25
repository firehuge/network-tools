"""Enterprise FHRP (VRRP v3 / HSRP v2 / GLBP) First-Hop Gateway Hijack Auditor.

Evaluates campus, datacenter, and branch First-Hop Redundancy Protocols
(VRRP v3 / RFC 9568, HSRP v2, GLBP) against rogue default-gateway MITM hijacks:
cryptographic authentication / IPsec AH, access-switchport VACL/PACL filters
blocking host-originated VRRP/HSRP multicasts (224.0.0.18 / 224.0.0.102),
deterministic priority & preemption hold-down timers, BFD sub-second failover,
and SOC SIEM alerting on unexpected active-gateway mastership transitions.
Aligned with IETF RFC 9568 & CIS Cisco/Arista/Juniper L2/L3 Benchmarks.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_FHRP_GATEWAY = [
    ("fhrp_vlan_domain", "Enterprise FHRP (VRRP v3 / HSRP v2 / GLBP) default-gateway domain", "text"),
    ("fhrp_protocol_stack", "FHRP Stack (VRRP v3 RFC 9568, HSRP v2 SHA-256, GLBP + BFD)", "text"),
    ("fhrp_crypto_auth_enforced", "Cryptographic FHRP authentication (HSRP v2 MD5/SHA or VRRP IPsec AH) active", "bool"),
    ("access_port_fhrp_pacl_blocked", "Access switchports drop host-originated VRRP/HSRP multicasts (224.0.0.18/.102)", "bool"),
    ("preempt_delay_priority_tuned", "Deterministic active/standby priorities & preemption reload-delay timers configured", "bool"),
    ("bfd_subsecond_failover_active", "BFD sub-second liveness tracking coupled to FHRP failover & uplink object tracking", "bool"),
    ("fhrp_master_change_siem_alert", "Unexpected FHRP active-router state transitions & auth failures alert NOC/SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified FHRP first-hop gateway security findings", "text"),
]

_DEMO_FHRP = [
    {
        "fhrp_vlan_domain": "prod-campus-core-hsrpv2-bfd-svis",
        "fhrp_protocol_stack": "HSRP v2 + VRRP v3 (Crypto Auth + Access-Port PACL Block + BFD Object Tracking)",
        "fhrp_crypto_auth_enforced": True,
        "access_port_fhrp_pacl_blocked": True,
        "preempt_delay_priority_tuned": True,
        "bfd_subsecond_failover_active": True,
        "fhrp_master_change_siem_alert": True,
    },
    {
        "fhrp_vlan_domain": "legacy-unauth-vrrp-open-access-vlans",
        "fhrp_protocol_stack": "Unauthenticated VRRP/HSRP (No Access PACL / Default Priority 100 / No BFD)",
        "fhrp_crypto_auth_enforced": False,
        "access_port_fhrp_pacl_blocked": False,
        "preempt_delay_priority_tuned": False,
        "bfd_subsecond_failover_active": False,
        "fhrp_master_change_siem_alert": False,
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


def audit_fhrp_first_hop_security(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_FHRP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("access_port_fhrp_pacl_blocked", False):
            risk += 30
            notes.append("Unfiltered access switchports allow any endpoint to inject priority-255 VRRP/HSRP packets and MITM the default gateway")
        if not item.get("fhrp_crypto_auth_enforced", False):
            risk += 25
            notes.append("Missing FHRP cryptographic authentication permits trivial default-gateway hijacking on shared VLANs")
        if not item.get("preempt_delay_priority_tuned", False):
            risk += 20
            notes.append("Missing preemption reload-delay timers cause traffic blackholing before BGP/IGP routing converges")
        if not item.get("bfd_subsecond_failover_active", False):
            risk += 15
            notes.append("Default multi-second FHRP timers without BFD/uplink tracking prolong outages during distribution failures")
        if not item.get("fhrp_master_change_siem_alert", False):
            risk += 10
            notes.append("Unexpected FHRP mastership changes are not alerted in NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "fhrp_vlan_domain": str(item.get("fhrp_vlan_domain", "unknown")),
            "fhrp_protocol_stack": str(item.get("fhrp_protocol_stack", "unknown")),
            "fhrp_crypto_auth_enforced": bool(item.get("fhrp_crypto_auth_enforced", False)),
            "access_port_fhrp_pacl_blocked": bool(item.get("access_port_fhrp_pacl_blocked", False)),
            "preempt_delay_priority_tuned": bool(item.get("preempt_delay_priority_tuned", False)),
            "bfd_subsecond_failover_active": bool(item.get("bfd_subsecond_failover_active", False)),
            "fhrp_master_change_siem_alert": bool(item.get("fhrp_master_change_siem_alert", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_fhrp_vrrpv3_hsrpv2_glbp_first_hop_hijack_auditor",
        "standards": ["IETF RFC 9568 (VRRP v3)", "CIS Network L2/L3 Benchmarks"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise FHRP (VRRP v3 / HSRP v2 / GLBP) First-Hop Gateway Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **FHRP Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| FHRP Domain | Protocol Stack | Crypto Auth | Access PACL | Preempt Delay | BFD | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['fhrp_vlan_domain']} | {r['fhrp_protocol_stack']} | "
            f"{'Yes' if r['fhrp_crypto_auth_enforced'] else 'No'} | "
            f"{'Yes' if r['access_port_fhrp_pacl_blocked'] else 'No'} | "
            f"{'Yes' if r['preempt_delay_priority_tuned'] else 'No'} | "
            f"{'Yes' if r['bfd_subsecond_failover_active'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/fhrp-vrrpv3-hsrpv2-glbp-hijack-sec/audit")
async def api_audit_fhrp_gateway(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_fhrp_first_hop_security(body.get("items"))


@router.post("/network/fhrp-vrrpv3-hsrpv2-glbp-hijack-sec.md", response_class=PlainTextResponse)
async def md_audit_fhrp_gateway(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_fhrp_first_hop_security(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

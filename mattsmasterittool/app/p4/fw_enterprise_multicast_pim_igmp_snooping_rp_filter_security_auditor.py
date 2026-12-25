"""Enterprise Multicast (PIM-SM / IGMPv3 / MLDv2) Snooping, RP Filtering & Flood Guard Auditor.

Evaluates multicast fabrics (trading floors, IPTV, campus streaming) for
IGMPv3/MLDv2 snooping blocking L2 broadcast floods, strict PIM-SM RP/BSR
boundary ACLs & MSDP auth, Source-Specific Multicast (SSM) scoping & storm
control, disabled multicast on guest/edge VLANs, and SIEM rogue-RP alerting.
Aligned with RFC 4609 (PIM-SM Security) and DISA Multicast Router STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MULTICAST = [
    ("mcast_domain", "Enterprise multicast routing domain or campus VLAN group", "text"),
    ("mcast_stack", "Multicast Stack (PIM-SM SSM, IGMPv3 Snooping, MSDP Auth, Storm-Control)", "text"),
    ("igmpv3_mldv2_snooping_enabled", "IGMPv3/MLDv2 snooping enabled on all access switches to prevent L2 floods", "bool"),
    ("pim_rp_bsr_boundary_acls", "PIM-SM RP/BSR boundary ACLs & MSDP MD5/TCP-AO auth block rogue RP injection", "bool"),
    ("ssm_group_scope_storm_control", "Source-Specific Multicast (SSM) group scoping & storm-control caps enforced", "bool"),
    ("guest_edge_mcast_disabled", "Multicast routing and PIM Hellos disabled on untrusted/guest/edge interfaces", "bool"),
    ("rogue_rp_flood_alerts_siem", "Rogue PIM RP advertisements and multicast storm thresholds alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified multicast PIM/IGMP snooping & RP security findings", "text"),
]

_DEMO_MCAST = [
    {
        "mcast_domain": "trading-floor-pim-ssm-fabric",
        "mcast_stack": "Arista/Cisco PIM-SM SSM + IGMPv3 Snooping + Strict RP/BSR Boundary ACLs",
        "igmpv3_mldv2_snooping_enabled": True,
        "pim_rp_bsr_boundary_acls": True,
        "ssm_group_scope_storm_control": True,
        "guest_edge_mcast_disabled": True,
        "rogue_rp_flood_alerts_siem": True,
    },
    {
        "mcast_domain": "campus-open-pim-no-snooping",
        "mcast_stack": "Open PIM-SM (No IGMP Snooping / Unfiltered BSR / Active on Guest VLAN)",
        "igmpv3_mldv2_snooping_enabled": False,
        "pim_rp_bsr_boundary_acls": False,
        "ssm_group_scope_storm_control": False,
        "guest_edge_mcast_disabled": False,
        "rogue_rp_flood_alerts_siem": False,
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


def audit_multicast_pim_igmp_rp(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MCAST
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("pim_rp_bsr_boundary_acls", False):
            risk += 30
            notes.append("Unfiltered PIM RP/BSR allows rogue Rendezvous Point injection & traffic hijack")
        if not item.get("igmpv3_mldv2_snooping_enabled", False):
            risk += 25
            notes.append("Missing IGMPv3/MLDv2 snooping turns multicast streams into L2 broadcast floods")
        if not item.get("guest_edge_mcast_disabled", False):
            risk += 20
            notes.append("PIM/multicast active on guest or untrusted edge VLANs expands attack surface")
        if not item.get("ssm_group_scope_storm_control", False):
            risk += 15
            notes.append("Missing SSM group scoping or multicast storm-control thresholds")
        if not item.get("rogue_rp_flood_alerts_siem", False):
            risk += 10
            notes.append("Rogue RP events and multicast storm triggers not monitored in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mcast_domain": str(item.get("mcast_domain", "unknown")),
            "mcast_stack": str(item.get("mcast_stack", "unknown")),
            "igmpv3_mldv2_snooping_enabled": bool(item.get("igmpv3_mldv2_snooping_enabled", False)),
            "pim_rp_bsr_boundary_acls": bool(item.get("pim_rp_bsr_boundary_acls", False)),
            "ssm_group_scope_storm_control": bool(item.get("ssm_group_scope_storm_control", False)),
            "guest_edge_mcast_disabled": bool(item.get("guest_edge_mcast_disabled", False)),
            "rogue_rp_flood_alerts_siem": bool(item.get("rogue_rp_flood_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_multicast_pim_igmp_snooping_rp_filter_security_auditor",
        "standards": ["RFC 4609 (PIM-SM Security)", "DISA Multicast Router STIG"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Multicast (PIM-SM / IGMPv3 / MLDv2) Snooping & RP Security Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Multicast Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Domain | Stack | IGMP Snoop | RP/BSR ACL | SSM/Storm | No Guest | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mcast_domain']} | {r['mcast_stack']} | "
            f"{'Yes' if r['igmpv3_mldv2_snooping_enabled'] else 'No'} | "
            f"{'Yes' if r['pim_rp_bsr_boundary_acls'] else 'No'} | "
            f"{'Yes' if r['ssm_group_scope_storm_control'] else 'No'} | "
            f"{'Yes' if r['guest_edge_mcast_disabled'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/multicast-pim-igmp-rp-guard/audit")
async def api_audit_multicast_pim(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_multicast_pim_igmp_rp(body.get("items"))


@router.post("/network/multicast-pim-igmp-rp-guard.md", response_class=PlainTextResponse)
async def md_audit_multicast_pim(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_multicast_pim_igmp_rp(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

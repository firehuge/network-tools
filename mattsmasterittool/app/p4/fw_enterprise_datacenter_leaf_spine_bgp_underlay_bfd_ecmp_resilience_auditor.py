"""Enterprise DC Leaf-Spine Clos Fabric (eBGP Underlay, BFD & ECMP) Resilience Auditor.

Evaluates data-center Clos fabrics (Arista, Cisco Nexus, Juniper QFX) for
sub-second BFD (<150ms) on leaf-spine eBGP links, storm-control broadcast/
multicast caps, BPDU/Root/Loop Guard on edge ports, RFC 8326 BGP graceful-
shutdown for zero-drop spine upgrades, and SIEM BFD-flap/ECMP-imbalance alerts.
Aligned with RFC 7938 BGP in Large Data Centers & RFC 8326 BGP GSHUT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DC_CLOS = [
    ("clos_fabric_name", "Enterprise data center Leaf-Spine Clos fabric domain", "text"),
    ("clos_hw_stack", "Clos Fabric Stack (Arista EOS, Cisco Nexus NX-OS, Juniper QFX/Apstra)", "text"),
    ("bfd_subsecond_ebgp_underlay", "Sub-second BFD (<150ms) active on 100% of leaf-spine eBGP ECMP underlay links", "bool"),
    ("storm_control_bpdu_root_guard", "Storm-control caps plus BPDU Guard, Root Guard and Loop Guard enforced on all edge ports", "bool"),
    ("ebgp_underlay_auth_maxprefix", "Leaf-spine eBGP sessions enforce authentication, strict AS-path filters and max-prefix caps", "bool"),
    ("bgp_gshut_rfc8326_zero_drop", "RFC 8326 BGP Graceful Shutdown verified for zero-packet-drop spine maintenance upgrades", "bool"),
    ("bfd_flap_ecmp_imbalance_siem", "BFD link-flaps, ECMP hash-imbalance drops and STP topology changes alert NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DC Leaf-Spine Clos eBGP underlay & BFD resilience findings", "text"),
]

_DEMO_CLOS = [
    {
        "clos_fabric_name": "prod-dc1-arista-clos-bfd-gshut",
        "clos_hw_stack": "Arista 7050X4/7280R3 Clos (eBGP RFC 7938 + 50ms BFD + BPDU/Storm Guard + RFC 8326)",
        "bfd_subsecond_ebgp_underlay": True,
        "storm_control_bpdu_root_guard": True,
        "ebgp_underlay_auth_maxprefix": True,
        "bgp_gshut_rfc8326_zero_drop": True,
        "bfd_flap_ecmp_imbalance_siem": True,
    },
    {
        "clos_fabric_name": "legacy-dc-no-bfd-no-storm-control",
        "clos_hw_stack": "Unprotected DC Fabric (90s BGP Hold Timers / No Storm Control / No BPDU Guard)",
        "bfd_subsecond_ebgp_underlay": False,
        "storm_control_bpdu_root_guard": False,
        "ebgp_underlay_auth_maxprefix": False,
        "bgp_gshut_rfc8326_zero_drop": False,
        "bfd_flap_ecmp_imbalance_siem": False,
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


def audit_dc_leaf_spine_ebgp_bfd_ecmp(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CLOS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("storm_control_bpdu_root_guard", False):
            risk += 30
            notes.append("Missing BPDU/Root Guard and storm-control lets a single miswired port take down the entire DC fabric")
        if not item.get("bfd_subsecond_ebgp_underlay", False):
            risk += 25
            notes.append("Default 90s BGP hold timers without BFD cause multi-second traffic blackholes on fiber/optic brownouts")
        if not item.get("ebgp_underlay_auth_maxprefix", False):
            risk += 20
            notes.append("Unauthenticated leaf-spine eBGP without max-prefix limits risks route-leak storms inside the DC")
        if not item.get("bgp_gshut_rfc8326_zero_drop", False):
            risk += 15
            notes.append("Lack of RFC 8326 BGP graceful-shutdown causes avoidable traffic drops during spine patching")
        if not item.get("bfd_flap_ecmp_imbalance_siem", False):
            risk += 10
            notes.append("Underlay BFD flaps and ECMP drop anomalies not alerted in NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "clos_fabric_name": str(item.get("clos_fabric_name", "unknown")),
            "clos_hw_stack": str(item.get("clos_hw_stack", "unknown")),
            "bfd_subsecond_ebgp_underlay": bool(item.get("bfd_subsecond_ebgp_underlay", False)),
            "storm_control_bpdu_root_guard": bool(item.get("storm_control_bpdu_root_guard", False)),
            "ebgp_underlay_auth_maxprefix": bool(item.get("ebgp_underlay_auth_maxprefix", False)),
            "bgp_gshut_rfc8326_zero_drop": bool(item.get("bgp_gshut_rfc8326_zero_drop", False)),
            "bfd_flap_ecmp_imbalance_siem": bool(item.get("bfd_flap_ecmp_imbalance_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_datacenter_leaf_spine_bgp_underlay_bfd_ecmp_resilience_auditor",
        "standards": ["RFC 7938 BGP in Large Data Centers", "RFC 8326 BGP GSHUT"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise DC Leaf-Spine Clos Fabric (eBGP Underlay, BFD & ECMP) Resilience Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Clos Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| Clos Fabric | Stack | <150ms BFD | Storm/BPDU | eBGP Auth | RFC 8326 | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['clos_fabric_name']} | {r['clos_hw_stack']} | "
            f"{'Yes' if r['bfd_subsecond_ebgp_underlay'] else 'No'} | "
            f"{'Yes' if r['storm_control_bpdu_root_guard'] else 'No'} | "
            f"{'Yes' if r['ebgp_underlay_auth_maxprefix'] else 'No'} | "
            f"{'Yes' if r['bgp_gshut_rfc8326_zero_drop'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dc-leaf-spine-ebgp-bfd-ecmp-sec/audit")
async def api_audit_dc_clos(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dc_leaf_spine_ebgp_bfd_ecmp(body.get("items"))


@router.post("/network/dc-leaf-spine-ebgp-bfd-ecmp-sec.md", response_class=PlainTextResponse)
async def md_audit_dc_clos(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dc_leaf_spine_ebgp_bfd_ecmp(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

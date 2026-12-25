"""Enterprise Cloud Interconnect (Direct Connect / ExpressRoute / GCP) MACsec & Peering Auditor.

Evaluates dedicated private cloud circuits for MACsec/IPsec encryption (zero
cleartext colocation carrier links), dual-location physical diversity, BGP
MD5/TCP-AO auth + strict prefix-list filtering, stateful firewall inspection
before on-prem core, and SIEM circuit-flap alerting.
Aligned with NIST SP 800-53 SC-8 / CP-8 and AWS/Azure Well-Architected Security.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CLOUD_DX = [
    ("interconnect_circuit", "Dedicated cloud interconnect circuit or colocation peering group", "text"),
    ("cloud_provider", "Provider Stack (AWS Direct Connect 10G MACsec, Azure ExpressRoute, GCP Dedicated)", "text"),
    ("macsec_or_ipsec_encrypted", "Private cloud circuit enforces hardware MACsec or IPsec overlay encryption", "bool"),
    ("dual_colo_physical_diversity", "Active/Active circuits terminate in two geographically diverse colocation facilities", "bool"),
    ("bgp_auth_and_prefix_filters", "BGP peering enforces MD5/TCP-AO auth, max-prefix caps & strict inbound/outbound filters", "bool"),
    ("ngfw_inspected_before_core", "All cloud-to-on-prem peering traffic traverses stateful NGFW before reaching internal core", "bool"),
    ("circuit_bgp_flaps_siem", "Circuit optical drops, MACsec flaps and unauthorized BGP prefixes alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified cloud Direct Connect / ExpressRoute MACsec & peering findings", "text"),
]

_DEMO_DX = [
    {
        "interconnect_circuit": "equinix-dc11-aws-dx-10g-macsec",
        "cloud_provider": "AWS Direct Connect 10G Dedicated (MACsec + Dual-Colo + PAN-OS Core FW)",
        "macsec_or_ipsec_encrypted": True,
        "dual_colo_physical_diversity": True,
        "bgp_auth_and_prefix_filters": True,
        "ngfw_inspected_before_core": True,
        "circuit_bgp_flaps_siem": True,
    },
    {
        "interconnect_circuit": "single-colo-cleartext-expressroute",
        "cloud_provider": "Single-Homed Cleartext ExpressRoute (Direct Core Routing / No Prefix Filters)",
        "macsec_or_ipsec_encrypted": False,
        "dual_colo_physical_diversity": False,
        "bgp_auth_and_prefix_filters": False,
        "ngfw_inspected_before_core": False,
        "circuit_bgp_flaps_siem": False,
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


def audit_cloud_dx_er_interconnect(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DX
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("macsec_or_ipsec_encrypted", False):
            risk += 30
            notes.append("Unencrypted private cloud circuit traverses third-party carrier/colo fiber in cleartext")
        if not item.get("ngfw_inspected_before_core", False):
            risk += 25
            notes.append("Cloud peering routes directly into on-prem core without stateful NGFW inspection")
        if not item.get("bgp_auth_and_prefix_filters", False):
            risk += 20
            notes.append("Missing BGP auth or strict prefix lists risks cloud route-leak blackholing")
        if not item.get("dual_colo_physical_diversity", False):
            risk += 15
            notes.append("Single colocation/carrier circuit creates single point of failure for hybrid cloud")
        if not item.get("circuit_bgp_flaps_siem", False):
            risk += 10
            notes.append("Cloud interconnect BGP/MACsec drop alerts not routed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "interconnect_circuit": str(item.get("interconnect_circuit", "unknown")),
            "cloud_provider": str(item.get("cloud_provider", "unknown")),
            "macsec_or_ipsec_encrypted": bool(item.get("macsec_or_ipsec_encrypted", False)),
            "dual_colo_physical_diversity": bool(item.get("dual_colo_physical_diversity", False)),
            "bgp_auth_and_prefix_filters": bool(item.get("bgp_auth_and_prefix_filters", False)),
            "ngfw_inspected_before_core": bool(item.get("ngfw_inspected_before_core", False)),
            "circuit_bgp_flaps_siem": bool(item.get("circuit_bgp_flaps_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_intercloud_directconnect_expressroute_macsec_peering_auditor",
        "standards": ["NIST SP 800-53 SC-8/CP-8", "AWS/Azure Well-Architected Hybrid Networking"],
        "total_circuits": len(results),
        "critical_circuits": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Cloud Interconnect (Direct Connect / ExpressRoute) MACsec & Peering Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Interconnect Circuits Audited:** {report['total_circuits']} ({report['critical_circuits']} critical)",
        "",
        "| Circuit | Provider | MACsec/IPsec | Dual-Colo | BGP Filter | NGFW Core | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['interconnect_circuit']} | {r['cloud_provider']} | "
            f"{'Yes' if r['macsec_or_ipsec_encrypted'] else 'No'} | "
            f"{'Yes' if r['dual_colo_physical_diversity'] else 'No'} | "
            f"{'Yes' if r['bgp_auth_and_prefix_filters'] else 'No'} | "
            f"{'Yes' if r['ngfw_inspected_before_core'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-dx-er-interconnect-macsec/audit")
async def api_audit_cloud_dx(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_dx_er_interconnect(body.get("items"))


@router.post("/network/cloud-dx-er-interconnect-macsec.md", response_class=PlainTextResponse)
async def md_audit_cloud_dx(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_dx_er_interconnect(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

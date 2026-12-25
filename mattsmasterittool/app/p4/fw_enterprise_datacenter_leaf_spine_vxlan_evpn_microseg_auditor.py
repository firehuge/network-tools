"""Enterprise Data-Center VXLAN/EVPN Fabric, VTEP Auth & Underlay Isolation Auditor.

Evaluates DC leaf-spine fabrics (Cisco ACI/NX-OS, Arista CloudVision EVPN,
Juniper Apstra) for underlay-to-overlay isolation, authenticated BGP EVPN
control plane, unauthorized VTEP & MAC-move storm suppression, tenant-VRF L3
firewall service-chaining, and SIEM EVPN fabric-anomaly alerting.
Aligned with RFC 7432 (BGP EVPN), NIST SP 800-53 SC-7, and DISA STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DC_EVPN = [
    ("dc_fabric", "Data-center leaf-spine VXLAN/EVPN fabric name", "text"),
    ("fabric_vendor", "Vendor (Arista EOS EVPN, Cisco NX-OS/ACI, Juniper Apstra)", "text"),
    ("underlay_overlay_isolated", "Underlay loopbacks/P2P links strictly unreachable from tenant overlay VRFs", "bool"),
    ("bgp_evpn_auth_enforced", "Spine-leaf BGP EVPN sessions enforce MD5/TCP-AO authentication", "bool"),
    ("vtep_and_mac_move_guarded", "Rogue VTEP UDP/4789 injection blocked; EVPN MAC-mobility storm damping active", "bool"),
    ("inter_vrf_fw_service_chained", "Inter-tenant VRF routing service-chained through stateful NGFW cluster", "bool"),
    ("evpn_anomalies_siem", "MAC-move damping trips, BGP EVPN flaps and VTEP drops streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DC VXLAN/EVPN fabric & underlay isolation findings", "text"),
]

_DEMO_EVPN = [
    {
        "dc_fabric": "dc-east-arista-vxlan-evpn-01",
        "fabric_vendor": "Arista EOS CloudVision EVPN + Stateful NGFW Service-Chain",
        "underlay_overlay_isolated": True,
        "bgp_evpn_auth_enforced": True,
        "vtep_and_mac_move_guarded": True,
        "inter_vrf_fw_service_chained": True,
        "evpn_anomalies_siem": True,
    },
    {
        "dc_fabric": "legacy-unauth-vxlan-flat-vrf",
        "fabric_vendor": "Unauthenticated VXLAN Fabric (No Underlay ACL / No FW Chain)",
        "underlay_overlay_isolated": False,
        "bgp_evpn_auth_enforced": False,
        "vtep_and_mac_move_guarded": False,
        "inter_vrf_fw_service_chained": False,
        "evpn_anomalies_siem": False,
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


def audit_dc_vxlan_evpn_fabric(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_EVPN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("underlay_overlay_isolated", False):
            risk += 30
            notes.append("Tenant workloads can reach fabric underlay IPs (VXLAN encapsulation spoof risk)")
        if not item.get("inter_vrf_fw_service_chained", False):
            risk += 25
            notes.append("Inter-VRF tenant traffic route-leaks without stateful NGFW inspection")
        if not item.get("vtep_and_mac_move_guarded", False):
            risk += 20
            notes.append("Missing rogue-VTEP UDP/4789 ACLs or EVPN MAC-mobility storm suppression")
        if not item.get("bgp_evpn_auth_enforced", False):
            risk += 15
            notes.append("Spine-leaf BGP EVPN control-plane sessions lack MD5/TCP-AO auth")
        if not item.get("evpn_anomalies_siem", False):
            risk += 10
            notes.append("EVPN MAC-move damping and VTEP security drops not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "dc_fabric": str(item.get("dc_fabric", "unknown")),
            "fabric_vendor": str(item.get("fabric_vendor", "unknown")),
            "underlay_overlay_isolated": bool(item.get("underlay_overlay_isolated", False)),
            "bgp_evpn_auth_enforced": bool(item.get("bgp_evpn_auth_enforced", False)),
            "vtep_and_mac_move_guarded": bool(item.get("vtep_and_mac_move_guarded", False)),
            "inter_vrf_fw_service_chained": bool(item.get("inter_vrf_fw_service_chained", False)),
            "evpn_anomalies_siem": bool(item.get("evpn_anomalies_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_datacenter_leaf_spine_vxlan_evpn_microseg_auditor",
        "standards": ["RFC 7432 (BGP EVPN)", "NIST SP 800-53 SC-7", "DISA STIG"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Data-Center VXLAN/EVPN Fabric, VTEP Auth & Underlay Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **DC Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| DC Fabric | Vendor | Underlay Iso | EVPN Auth | VTEP Guard | FW Chain | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['dc_fabric']} | {r['fabric_vendor']} | "
            f"{'Yes' if r['underlay_overlay_isolated'] else 'No'} | "
            f"{'Yes' if r['bgp_evpn_auth_enforced'] else 'No'} | "
            f"{'Yes' if r['vtep_and_mac_move_guarded'] else 'No'} | "
            f"{'Yes' if r['inter_vrf_fw_service_chained'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dc-vxlan-evpn-vtep-underlay-sec/audit")
async def api_audit_dc_evpn(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_dc_vxlan_evpn_fabric(body.get("items"))


@router.post("/network/dc-vxlan-evpn-vtep-underlay-sec.md", response_class=PlainTextResponse)
async def md_audit_dc_evpn(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_dc_vxlan_evpn_fabric(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

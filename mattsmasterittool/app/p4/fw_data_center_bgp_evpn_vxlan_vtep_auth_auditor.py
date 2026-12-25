"""Data Center EVPN-VXLAN VTEP Authentication & Multi-Tenant VNI Isolation Auditor.

Evaluates spine-leaf EVPN-VXLAN fabrics for BGP EVPN TCP-AO/MD5 peer auth,
strict VTEP loopback allowlists, stateful firewall inspection on inter-VRF
route leaks, BUM storm-control rate limits, and MAC-mobility spoofing alerts.
Aligned with NIST SP 800-53 SC-7, RFC 7432/8365, and CIS Network Benchmarks.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_EVPN_VTEP = [
    ("fabric_name", "Data center EVPN-VXLAN fabric or pod name", "text"),
    ("fabric_vendor", "Vendor (Arista EOS, Cisco NX-OS, Juniper QFX, Cumulus)", "text"),
    ("evpn_bgp_peer_auth", "BGP EVPN spine-leaf sessions authenticated via TCP-AO or MD5", "bool"),
    ("vtep_peer_allowlist_locked", "VXLAN UDP/4789 accepted strictly from authorized VTEP loopbacks", "bool"),
    ("inter_vrf_fw_inspected", "Inter-VRF/VNI route-leaking forced through stateful NGFW", "bool"),
    ("bum_storm_control_active", "Broadcast/unknown-unicast/multicast (BUM) storm control enforced", "bool"),
    ("mac_mobility_alerts_siem", "Rapid MAC-mobility / rogue VTEP events alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified EVPN-VXLAN VTEP isolation findings", "text"),
]

_DEMO_EVPN = [
    {
        "fabric_name": "dc-east-arista-evpn-pod1",
        "fabric_vendor": "Arista EOS EVPN-VXLAN",
        "evpn_bgp_peer_auth": True,
        "vtep_peer_allowlist_locked": True,
        "inter_vrf_fw_inspected": True,
        "bum_storm_control_active": True,
        "mac_mobility_alerts_siem": True,
    },
    {
        "fabric_name": "dc-legacy-open-vxlan-pod",
        "fabric_vendor": "Unauthenticated VXLAN Fabric",
        "evpn_bgp_peer_auth": False,
        "vtep_peer_allowlist_locked": False,
        "inter_vrf_fw_inspected": False,
        "bum_storm_control_active": False,
        "mac_mobility_alerts_siem": False,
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


def audit_evpn_vxlan_vtep(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_EVPN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("evpn_bgp_peer_auth", False):
            risk += 25
            notes.append("Spine-leaf BGP EVPN sessions lack TCP-AO/MD5 authentication")
        if not item.get("vtep_peer_allowlist_locked", False):
            risk += 25
            notes.append("VXLAN UDP/4789 not locked to authorized VTEP loopback ACL")
        if not item.get("inter_vrf_fw_inspected", False):
            risk += 20
            notes.append("Inter-VRF/VNI route leaking bypasses stateful firewall inspection")
        if not item.get("bum_storm_control_active", False):
            risk += 15
            notes.append("VXLAN overlay lacks BUM storm-control rate limits")
        if not item.get("mac_mobility_alerts_siem", False):
            risk += 15
            notes.append("MAC-mobility and rogue-VTEP anomalies not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "fabric_name": str(item.get("fabric_name", "unknown")),
            "fabric_vendor": str(item.get("fabric_vendor", "unknown")),
            "evpn_bgp_peer_auth": bool(item.get("evpn_bgp_peer_auth", False)),
            "vtep_peer_allowlist_locked": bool(item.get("vtep_peer_allowlist_locked", False)),
            "inter_vrf_fw_inspected": bool(item.get("inter_vrf_fw_inspected", False)),
            "bum_storm_control_active": bool(item.get("bum_storm_control_active", False)),
            "mac_mobility_alerts_siem": bool(item.get("mac_mobility_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_data_center_bgp_evpn_vxlan_vtep_auth_auditor",
        "standards": ["NIST SP 800-53 SC-7", "RFC 7432 / 8365", "CIS Network"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Data Center EVPN-VXLAN VTEP Authentication & VNI Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| Fabric | Vendor | EVPN Auth | VTEP ACL | Inter-VRF FW | BUM Ctrl | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['fabric_name']} | {r['fabric_vendor']} | "
            f"{'Yes' if r['evpn_bgp_peer_auth'] else 'No'} | "
            f"{'Yes' if r['vtep_peer_allowlist_locked'] else 'No'} | "
            f"{'Yes' if r['inter_vrf_fw_inspected'] else 'No'} | "
            f"{'Yes' if r['bum_storm_control_active'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/dc-evpn-vxlan-vtep-isolation/audit")
async def api_audit_evpn_vtep(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_evpn_vxlan_vtep(body.get("items"))


@router.post("/network/dc-evpn-vxlan-vtep-isolation.md", response_class=PlainTextResponse)
async def md_audit_evpn_vtep(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_evpn_vxlan_vtep(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

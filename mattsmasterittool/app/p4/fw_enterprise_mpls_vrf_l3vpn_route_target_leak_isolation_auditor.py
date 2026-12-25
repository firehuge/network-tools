"""Enterprise MPLS L3VPN VRF Route-Target Leak, Inter-VRF Firewall & PE Hardening Auditor.

Evaluates enterprise MPLS / VRF-Lite backbones (Cisco IOS-XR/XE, Juniper MX,
Arista) for strict Route-Target (RT) tenant isolation, mandatory stateful
firewall inspection on all inter-VRF route leaks, LDP/RSVP TCP-AO/MD5 auth &
label-spoof filters, core TTL hiding, and SIEM VRF-leak alerting.
Aligned with RFC 4381 (MPLS L3VPN Security) and DISA MPLS L3VPN STIG.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MPLS_VRF = [
    ("mpls_backbone", "Enterprise MPLS L3VPN or VRF-Lite PE routing domain", "text"),
    ("pe_platform", "PE Router Platform (Cisco IOS-XR, Juniper MX, Arista EOS, IOS-XE)", "text"),
    ("strict_vrf_rt_no_accidental_leak", "VRF Route-Target import/export policies audited with zero unintended tenant leaks", "bool"),
    ("inter_vrf_traffic_fw_inspected", "Every authorized inter-VRF leak traverses a stateful NGFW inspection hop", "bool"),
    ("ldp_rsvp_auth_label_spoof_drop", "LDP/RSVP-TE sessions use TCP-AO/MD5 auth and PE drops external labeled packets", "bool"),
    ("ttl_propagate_disabled_core_hid", "MPLS TTL propagation disabled at PE edge to hide internal core router topology", "bool"),
    ("vrf_route_leak_alerts_siem", "Unauthorized VPNv4 Route-Target changes and LDP flaps alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified MPLS L3VPN VRF isolation & PE hardening findings", "text"),
]

_DEMO_MPLS = [
    {
        "mpls_backbone": "wan-core-mpls-l3vpn-pe-ring",
        "pe_platform": "Cisco IOS-XR PE (Strict RT + NGFW Inter-VRF + TCP-AO LDP)",
        "strict_vrf_rt_no_accidental_leak": True,
        "inter_vrf_traffic_fw_inspected": True,
        "ldp_rsvp_auth_label_spoof_drop": True,
        "ttl_propagate_disabled_core_hid": True,
        "vrf_route_leak_alerts_siem": True,
    },
    {
        "mpls_backbone": "legacy-vrflite-uninspected-leak",
        "pe_platform": "Unauthenticated LDP Core (Direct Inter-VRF Leak Bypassing Firewall)",
        "strict_vrf_rt_no_accidental_leak": False,
        "inter_vrf_traffic_fw_inspected": False,
        "ldp_rsvp_auth_label_spoof_drop": False,
        "ttl_propagate_disabled_core_hid": False,
        "vrf_route_leak_alerts_siem": False,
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


def audit_mpls_vrf_rt_isolation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MPLS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("strict_vrf_rt_no_accidental_leak", False):
            risk += 30
            notes.append("Misconfigured VRF Route-Target import/export leaks routes across security zones")
        if not item.get("inter_vrf_traffic_fw_inspected", False):
            risk += 25
            notes.append("Inter-VRF route leaking bypasses stateful firewall inspection")
        if not item.get("ldp_rsvp_auth_label_spoof_drop", False):
            risk += 25
            notes.append("Unauthenticated LDP/RSVP or missing edge label-spoof filter exposes MPLS core")
        if not item.get("ttl_propagate_disabled_core_hid", False):
            risk += 10
            notes.append("MPLS TTL propagation exposes internal P/PE core hops to external traceroute")
        if not item.get("vrf_route_leak_alerts_siem", False):
            risk += 10
            notes.append("VPNv4 RT changes and LDP session flaps not monitored in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mpls_backbone": str(item.get("mpls_backbone", "unknown")),
            "pe_platform": str(item.get("pe_platform", "unknown")),
            "strict_vrf_rt_no_accidental_leak": bool(item.get("strict_vrf_rt_no_accidental_leak", False)),
            "inter_vrf_traffic_fw_inspected": bool(item.get("inter_vrf_traffic_fw_inspected", False)),
            "ldp_rsvp_auth_label_spoof_drop": bool(item.get("ldp_rsvp_auth_label_spoof_drop", False)),
            "ttl_propagate_disabled_core_hid": bool(item.get("ttl_propagate_disabled_core_hid", False)),
            "vrf_route_leak_alerts_siem": bool(item.get("vrf_route_leak_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_mpls_vrf_l3vpn_route_target_leak_isolation_auditor",
        "standards": ["RFC 4381 (MPLS L3VPN Security)", "DISA MPLS L3VPN STIG"],
        "total_backbones": len(results),
        "critical_backbones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise MPLS L3VPN VRF Route-Target Leak, Inter-VRF Firewall & PE Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **MPLS Backbones Audited:** {report['total_backbones']} ({report['critical_backbones']} critical)",
        "",
        "| MPLS Backbone | PE Platform | Strict RT | FW Inspect | LDP Auth | Core Hid | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mpls_backbone']} | {r['pe_platform']} | "
            f"{'Yes' if r['strict_vrf_rt_no_accidental_leak'] else 'No'} | "
            f"{'Yes' if r['inter_vrf_traffic_fw_inspected'] else 'No'} | "
            f"{'Yes' if r['ldp_rsvp_auth_label_spoof_drop'] else 'No'} | "
            f"{'Yes' if r['ttl_propagate_disabled_core_hid'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/mpls-vrf-l3vpn-rt-isolation/audit")
async def api_audit_mpls_vrf(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_mpls_vrf_rt_isolation(body.get("items"))


@router.post("/network/mpls-vrf-l3vpn-rt-isolation.md", response_class=PlainTextResponse)
async def md_audit_mpls_vrf(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_mpls_vrf_rt_isolation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""Enterprise Physical Security PACS (Lenel / Genetec / ONVIF) VLAN Isolation Auditor.

Evaluates Physical Access Control Systems (LenelS2 OnGuard, Genetec Synergis,
Software House CCURE) and exterior ONVIF PoE IP cameras for dedicated security
VLAN/VRF isolation, 802.1X EAP-TLS / MACsec on exposed exterior PoE drops
(preventing outdoor camera cable-tap LAN intrusion), encrypted OSDP v2 / TLS
door-controller links, zero direct internet egress, and SOC SIEM link-down &
rogue-MAC alerting. Aligned with NIST SP 800-116 & CISA Physical-Cyber Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PACS_ONVIF = [
    ("pacs_site_domain", "Enterprise Physical Security PACS & ONVIF camera network domain", "text"),
    ("pacs_platform_stack", "PACS Stack (LenelS2 OnGuard, Genetec Security Center, CCURE, Axis ONVIF)", "text"),
    ("dedicated_pacs_vrf_isolated", "PACS door controllers & NVR/ONVIF cameras isolated on dedicated security VRF", "bool"),
    ("exterior_poe_dot1x_macsec", "Exposed exterior PoE camera/reader switchports enforce 802.1X EAP-TLS or MACsec", "bool"),
    ("osdpv2_tls_controller_comms", "Door-controller & VMS streams enforce OSDP v2 AES-128 & TLS (zero cleartext Wiegand/RTSP)", "bool"),
    ("pacs_zero_internet_egress", "PACS controllers & ONVIF cameras blocked from all direct internet egress", "bool"),
    ("exterior_link_flap_siem_alert", "Exterior PoE link-down, rogue MAC & 802.1X auth failures alert SOC & physical security", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Physical Security PACS & ONVIF network isolation findings", "text"),
]

_DEMO_PACS = [
    {
        "pacs_site_domain": "prod-hq-genetec-lenel-pacs-vrf",
        "pacs_platform_stack": "Genetec + LenelS2 + Axis ONVIF (Dedicated VRF + Exterior 802.1X/MACsec + OSDP v2)",
        "dedicated_pacs_vrf_isolated": True,
        "exterior_poe_dot1x_macsec": True,
        "osdpv2_tls_controller_comms": True,
        "pacs_zero_internet_egress": True,
        "exterior_link_flap_siem_alert": True,
    },
    {
        "pacs_site_domain": "legacy-exterior-poe-corp-vlan",
        "pacs_platform_stack": "Exterior PoE Cameras on Corporate LAN (No 802.1X / Cleartext RTSP / Internet NAT)",
        "dedicated_pacs_vrf_isolated": False,
        "exterior_poe_dot1x_macsec": False,
        "osdpv2_tls_controller_comms": False,
        "pacs_zero_internet_egress": False,
        "exterior_link_flap_siem_alert": False,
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


def audit_pacs_onvif_isolation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PACS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("exterior_poe_dot1x_macsec", False):
            risk += 30
            notes.append("Unauthenticated exterior PoE camera/reader drops allow physical RJ45 cable-tap intrusion into internal LAN")
        if not item.get("dedicated_pacs_vrf_isolated", False):
            risk += 25
            notes.append("PACS door controllers and NVRs share corporate VLANs, enabling lateral takeover of physical doors")
        if not item.get("osdpv2_tls_controller_comms", False):
            risk += 20
            notes.append("Cleartext Wiegand/RTSP or unencrypted controller links allow badge cloning and video feed spoofing")
        if not item.get("pacs_zero_internet_egress", False):
            risk += 15
            notes.append("Direct internet egress on IP cameras/NVRs exposes PACS hardware to botnet recruitment and cloud leaks")
        if not item.get("exterior_link_flap_siem_alert", False):
            risk += 10
            notes.append("Exterior PoE cable-unplug and 802.1X tamper events do not alert SOC or physical security")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "pacs_site_domain": str(item.get("pacs_site_domain", "unknown")),
            "pacs_platform_stack": str(item.get("pacs_platform_stack", "unknown")),
            "dedicated_pacs_vrf_isolated": bool(item.get("dedicated_pacs_vrf_isolated", False)),
            "exterior_poe_dot1x_macsec": bool(item.get("exterior_poe_dot1x_macsec", False)),
            "osdpv2_tls_controller_comms": bool(item.get("osdpv2_tls_controller_comms", False)),
            "pacs_zero_internet_egress": bool(item.get("pacs_zero_internet_egress", False)),
            "exterior_link_flap_siem_alert": bool(item.get("exterior_link_flap_siem_alert", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_physical_security_pacs_lenel_genetec_onvif_vlan_auditor",
        "standards": ["NIST SP 800-116 (PACS)", "CISA Cyber-Physical Convergence Guidance"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Physical Security PACS (Lenel / Genetec / ONVIF) VLAN Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **PACS Sites Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| PACS Site | Platform Stack | VRF Isolated | Ext 802.1X/MACsec | OSDP v2/TLS | Zero Internet | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['pacs_site_domain']} | {r['pacs_platform_stack']} | "
            f"{'Yes' if r['dedicated_pacs_vrf_isolated'] else 'No'} | "
            f"{'Yes' if r['exterior_poe_dot1x_macsec'] else 'No'} | "
            f"{'Yes' if r['osdpv2_tls_controller_comms'] else 'No'} | "
            f"{'Yes' if r['pacs_zero_internet_egress'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pacs-lenel-genetec-onvif-vlan-sec/audit")
async def api_audit_pacs_onvif(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pacs_onvif_isolation(body.get("items"))


@router.post("/network/pacs-lenel-genetec-onvif-vlan-sec.md", response_class=PlainTextResponse)
async def md_audit_pacs_onvif(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pacs_onvif_isolation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

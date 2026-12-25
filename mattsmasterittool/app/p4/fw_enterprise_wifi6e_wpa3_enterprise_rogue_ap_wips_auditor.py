"""Enterprise Wi-Fi 6E / WPA3-Enterprise, PMF & Rogue-AP WIPS Containment Auditor.

Evaluates corporate wireless deployments for WPA3-Enterprise EAP-TLS + mandatory
802.11w PMF, active WIPS rogue-AP/evil-twin containment, client-isolated guest
VLANs, encrypted CAPWAP/DTLS AP tunnels, and SIEM WIPS alerting.
Aligned with NIST SP 800-153, Wi-Fi Alliance WPA3-Enterprise, and PCI-DSS v4.0.1.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WIFI6E_WIPS = [
    ("wlan_site", "Enterprise wireless site or controller profile name", "text"),
    ("wlan_vendor", "Vendor (Juniper Mist, Cisco Catalyst 9800, Aruba Central, Meraki)", "text"),
    ("wpa3_eaptls_pmf_required", "Corporate SSID enforces WPA3-Enterprise EAP-TLS + 802.11w PMF required", "bool"),
    ("wips_rogue_ap_containment", "Active WIPS detects and contains rogue APs and evil-twin SSIDs", "bool"),
    ("guest_client_isolation_dmz", "Guest SSID enforces L2 client isolation and direct DMZ internet-only egress", "bool"),
    ("ap_controller_dtls_encrypted", "AP-to-controller CAPWAP/control & data tunnels enforce DTLS/TLS", "bool"),
    ("wips_alerts_streamed_siem", "Rogue-AP, deauth-flood and EAP-failure events streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Wi-Fi 6E / WPA3-Enterprise & WIPS findings", "text"),
]

_DEMO_WIFI6E = [
    {
        "wlan_site": "hq-wifi6e-mist-wpa3-eaptls",
        "wlan_vendor": "Juniper Mist Wi-Fi 6E + WIPS",
        "wpa3_eaptls_pmf_required": True,
        "wips_rogue_ap_containment": True,
        "guest_client_isolation_dmz": True,
        "ap_controller_dtls_encrypted": True,
        "wips_alerts_streamed_siem": True,
    },
    {
        "wlan_site": "branch-wpa2-psk-shared-lan",
        "wlan_vendor": "Legacy WPA2-PSK APs",
        "wpa3_eaptls_pmf_required": False,
        "wips_rogue_ap_containment": False,
        "guest_client_isolation_dmz": False,
        "ap_controller_dtls_encrypted": False,
        "wips_alerts_streamed_siem": False,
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


def audit_wifi6e_wpa3_wips(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WIFI6E
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("wpa3_eaptls_pmf_required", False):
            risk += 30
            notes.append("Corporate SSID uses legacy WPA2-PSK or lacks mandatory 802.11w PMF")
        if not item.get("wips_rogue_ap_containment", False):
            risk += 20
            notes.append("No active WIPS rogue-AP or evil-twin containment enabled")
        if not item.get("guest_client_isolation_dmz", False):
            risk += 20
            notes.append("Guest Wi-Fi lacks L2 client isolation or reaches internal LAN")
        if not item.get("ap_controller_dtls_encrypted", False):
            risk += 15
            notes.append("AP-to-controller CAPWAP tunnels lack DTLS/TLS encryption")
        if not item.get("wips_alerts_streamed_siem", False):
            risk += 15
            notes.append("Wireless rogue-AP and deauth-flood alerts not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "wlan_site": str(item.get("wlan_site", "unknown")),
            "wlan_vendor": str(item.get("wlan_vendor", "unknown")),
            "wpa3_eaptls_pmf_required": bool(item.get("wpa3_eaptls_pmf_required", False)),
            "wips_rogue_ap_containment": bool(item.get("wips_rogue_ap_containment", False)),
            "guest_client_isolation_dmz": bool(item.get("guest_client_isolation_dmz", False)),
            "ap_controller_dtls_encrypted": bool(item.get("ap_controller_dtls_encrypted", False)),
            "wips_alerts_streamed_siem": bool(item.get("wips_alerts_streamed_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_wifi6e_wpa3_enterprise_rogue_ap_wips_auditor",
        "standards": ["NIST SP 800-153", "WPA3-Enterprise", "PCI-DSS v4.0.1"],
        "total_sites": len(results),
        "critical_sites": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Wi-Fi 6E / WPA3-Enterprise, PMF & Rogue-AP WIPS Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Wireless Sites Audited:** {report['total_sites']} ({report['critical_sites']} critical)",
        "",
        "| Site | Vendor | WPA3+PMF | WIPS | Guest DMZ | AP DTLS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['wlan_site']} | {r['wlan_vendor']} | "
            f"{'Yes' if r['wpa3_eaptls_pmf_required'] else 'No'} | "
            f"{'Yes' if r['wips_rogue_ap_containment'] else 'No'} | "
            f"{'Yes' if r['guest_client_isolation_dmz'] else 'No'} | "
            f"{'Yes' if r['ap_controller_dtls_encrypted'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/wifi6e-wpa3-enterprise-wips-rogue-ap/audit")
async def api_audit_wifi6e_wips(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_wifi6e_wpa3_wips(body.get("items"))


@router.post("/network/wifi6e-wpa3-enterprise-wips-rogue-ap.md", response_class=PlainTextResponse)
async def md_audit_wifi6e_wips(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_wifi6e_wpa3_wips(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

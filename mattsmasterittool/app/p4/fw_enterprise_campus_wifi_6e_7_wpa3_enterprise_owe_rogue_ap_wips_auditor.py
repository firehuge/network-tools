"""Enterprise Campus Wi-Fi 6E/7 WPA3-Enterprise, OWE Guest & Rogue-AP WIPS Auditor.

Evaluates enterprise WLAN controllers (Cisco Catalyst 9800, Aruba Central,
Juniper Mist) for mandatory WPA3-Enterprise (802.1X EAP-TLS + 802.11w PMF)
with zero WPA2-PSK/TKIP on corporate SSIDs, OWE + client-isolation on guest
SSIDs, active 24/7 WIPS rogue-AP/evil-twin containment, RadSec encrypted AAA,
and SIEM evil-twin/deauth-flood alerting.
Aligned with NIST SP 800-153 Wireless Security & Wi-Fi Alliance WPA3-Enterprise.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WIFI6E_WIPS = [
    ("wlan_campus_domain", "Enterprise campus Wi-Fi 6E/7 controller domain or wireless site", "text"),
    ("wlan_controller_stack", "WLAN Stack (Cisco C9800, Aruba Central, Juniper Mist, FortiAP)", "text"),
    ("wpa3_ent_eaptls_pmf_enforced", "Corporate SSIDs enforce WPA3-Enterprise 802.1X EAP-TLS + 802.11w PMF (zero PSK/TKIP)", "bool"),
    ("guest_owe_client_isolated", "Guest SSIDs use OWE encryption, peer-to-peer client isolation & dedicated DMZ egress", "bool"),
    ("wips_rogue_ap_eviltwin_active", "24/7 WIPS sensors detect and alert/contain rogue APs and corporate evil-twin SSIDs", "bool"),
    ("radsec_tls_aaa_transport_on", "AP/WLC-to-RADIUS AAA traffic encrypted via RadSec (TLS/TCP 2083) instead of cleartext UDP", "bool"),
    ("eviltwin_deauth_flood_siem", "Rogue AP detections, evil-twin spoofs and 802.11 deauth floods stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified campus Wi-Fi 6E/7 WPA3-Enterprise & WIPS findings", "text"),
]

_DEMO_WIFI = [
    {
        "wlan_campus_domain": "hq-campus-wifi6e-c9800-wpa3-wips",
        "wlan_controller_stack": "Cisco Catalyst 9800 + ISE (WPA3-Ent EAP-TLS + 802.11w + OWE Guest + WIPS + RadSec)",
        "wpa3_ent_eaptls_pmf_enforced": True,
        "guest_owe_client_isolated": True,
        "wips_rogue_ap_eviltwin_active": True,
        "radsec_tls_aaa_transport_on": True,
        "eviltwin_deauth_flood_siem": True,
    },
    {
        "wlan_campus_domain": "legacy-branch-wpa2-psk-open-guest",
        "wlan_controller_stack": "Standalone APs (Shared Corporate WPA2-PSK / Open Unisolated Guest / No WIPS)",
        "wpa3_ent_eaptls_pmf_enforced": False,
        "guest_owe_client_isolated": False,
        "wips_rogue_ap_eviltwin_active": False,
        "radsec_tls_aaa_transport_on": False,
        "eviltwin_deauth_flood_siem": False,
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


def audit_wifi6e_wpa3_ent_owe_rogue_wips(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WIFI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("wpa3_ent_eaptls_pmf_enforced", False):
            risk += 30
            notes.append("Corporate SSIDs without WPA3-Enterprise EAP-TLS/PMF risk offline PSK cracking & deauth attacks")
        if not item.get("wips_rogue_ap_eviltwin_active", False):
            risk += 25
            notes.append("Missing 24/7 WIPS rogue-AP detection allows evil-twin credential harvesting in parking lots/lobbies")
        if not item.get("guest_owe_client_isolated", False):
            risk += 20
            notes.append("Unencrypted/unisolated guest Wi-Fi enables local MITM sniffing & lateral peer-to-peer attacks")
        if not item.get("radsec_tls_aaa_transport_on", False):
            risk += 15
            notes.append("Legacy UDP RADIUS over WAN exposes weak MD5 authenticators instead of RadSec TLS transport")
        if not item.get("eviltwin_deauth_flood_siem", False):
            risk += 10
            notes.append("Rogue AP and wireless RF DoS telemetry not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "wlan_campus_domain": str(item.get("wlan_campus_domain", "unknown")),
            "wlan_controller_stack": str(item.get("wlan_controller_stack", "unknown")),
            "wpa3_ent_eaptls_pmf_enforced": bool(item.get("wpa3_ent_eaptls_pmf_enforced", False)),
            "guest_owe_client_isolated": bool(item.get("guest_owe_client_isolated", False)),
            "wips_rogue_ap_eviltwin_active": bool(item.get("wips_rogue_ap_eviltwin_active", False)),
            "radsec_tls_aaa_transport_on": bool(item.get("radsec_tls_aaa_transport_on", False)),
            "eviltwin_deauth_flood_siem": bool(item.get("eviltwin_deauth_flood_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_campus_wifi_6e_7_wpa3_enterprise_owe_rogue_ap_wips_auditor",
        "standards": ["NIST SP 800-153 Wireless Security", "Wi-Fi Alliance WPA3-Enterprise"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Campus Wi-Fi 6E/7 WPA3-Enterprise, OWE Guest & Rogue-AP WIPS Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **WLAN Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| WLAN Domain | Stack | WPA3-Ent | OWE Guest | 24/7 WIPS | RadSec | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['wlan_campus_domain']} | {r['wlan_controller_stack']} | "
            f"{'Yes' if r['wpa3_ent_eaptls_pmf_enforced'] else 'No'} | "
            f"{'Yes' if r['guest_owe_client_isolated'] else 'No'} | "
            f"{'Yes' if r['wips_rogue_ap_eviltwin_active'] else 'No'} | "
            f"{'Yes' if r['radsec_tls_aaa_transport_on'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/wifi6e-wpa3-ent-owe-rogue-wips/audit")
async def api_audit_wifi6e_wips(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_wifi6e_wpa3_ent_owe_rogue_wips(body.get("items"))


@router.post("/network/wifi6e-wpa3-ent-owe-rogue-wips.md", response_class=PlainTextResponse)
async def md_audit_wifi6e_wips(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_wifi6e_wpa3_ent_owe_rogue_wips(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

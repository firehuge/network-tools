"""Enterprise Wi-Fi 6E / WPA3-Enterprise EAP-TLS, PMF & WIPS Rogue-AP Auditor.

Evaluates corporate wireless controllers and AP fleets (Cisco Catalyst 9800,
Aruba Central, Juniper Mist, Meraki) for WPA3-Enterprise EAP-TLS certificate
auth (zero corp PSK or PEAP-MSCHAPv2 relay risk), 802.11w PMF required,
automated WIPS rogue-AP wired containment, dynamic VLAN role isolation, and
SIEM rogue-AP/EAP-failure alerting.
Aligned with NIST SP 800-153 (Wireless Security) & Wi-Fi Alliance WPA3-Ent.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WIFI_WPA3 = [
    ("wlan_site_profile", "Enterprise corporate wireless controller or site SSID profile", "text"),
    ("wlan_platform", "Wireless Stack (Cisco Catalyst 9800, Aruba Central, Juniper Mist, Meraki)", "text"),
    ("wpa3_ent_eaptls_no_psk_peap", "Corporate SSIDs enforce WPA3-Enterprise EAP-TLS certs (zero PSK or PEAP-MSCHAPv2)", "bool"),
    ("pmf_80211w_required", "Protected Management Frames (802.11w PMF) required blocking deauth/Evil-Twin attacks", "bool"),
    ("wips_rogue_ap_auto_contained", "Dedicated WIPS detects and auto-contains rogue/honeypot APs connected to corp LAN", "bool"),
    ("dynamic_vlan_role_isolated", "RADIUS/ISE dynamic VLANs isolate corporate, BYOD and IoT wireless clients", "bool"),
    ("rogue_ap_eap_fails_siem", "Rogue-AP sightings, Evil-Twin probes and EAP-TLS failures stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified corporate Wi-Fi WPA3-Enterprise EAP-TLS, PMF & WIPS findings", "text"),
]

_DEMO_WIFI_WPA3 = [
    {
        "wlan_site_profile": "hq-campus-wpa3-eaptls-wips-9800",
        "wlan_platform": "Cisco Catalyst 9800 + ISE EAP-TLS (WPA3-Ent + 802.11w PMF + WIPS)",
        "wpa3_ent_eaptls_no_psk_peap": True,
        "pmf_80211w_required": True,
        "wips_rogue_ap_auto_contained": True,
        "dynamic_vlan_role_isolated": True,
        "rogue_ap_eap_fails_siem": True,
    },
    {
        "wlan_site_profile": "branch-corp-wpa2-psk-no-wips",
        "wlan_platform": "Legacy Corporate WPA2-PSK / PEAP-MSCHAPv2 (No PMF / No Rogue-AP WIPS)",
        "wpa3_ent_eaptls_no_psk_peap": False,
        "pmf_80211w_required": False,
        "wips_rogue_ap_auto_contained": False,
        "dynamic_vlan_role_isolated": False,
        "rogue_ap_eap_fails_siem": False,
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


def audit_wifi_wpa3_eaptls_wips(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WIFI_WPA3
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("wpa3_ent_eaptls_no_psk_peap", False):
            risk += 30
            notes.append("Corporate SSID uses static PSK or PEAP-MSCHAPv2 vulnerable to Evil-Twin NTLM relay")
        if not item.get("wips_rogue_ap_auto_contained", False):
            risk += 25
            notes.append("Missing WIPS allows unauthorized rogue APs plugged into wall jacks to bypass NAC")
        if not item.get("pmf_80211w_required", False):
            risk += 20
            notes.append("Missing 802.11w PMF allows unauthenticated deauth floods & Evil-Twin hijacking")
        if not item.get("dynamic_vlan_role_isolated", False):
            risk += 15
            notes.append("BYOD/IoT wireless clients share corporate VLAN without dynamic role isolation")
        if not item.get("rogue_ap_eap_fails_siem", False):
            risk += 10
            notes.append("Wireless rogue-AP and EAP authentication anomalies not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "wlan_site_profile": str(item.get("wlan_site_profile", "unknown")),
            "wlan_platform": str(item.get("wlan_platform", "unknown")),
            "wpa3_ent_eaptls_no_psk_peap": bool(item.get("wpa3_ent_eaptls_no_psk_peap", False)),
            "pmf_80211w_required": bool(item.get("pmf_80211w_required", False)),
            "wips_rogue_ap_auto_contained": bool(item.get("wips_rogue_ap_auto_contained", False)),
            "dynamic_vlan_role_isolated": bool(item.get("dynamic_vlan_role_isolated", False)),
            "rogue_ap_eap_fails_siem": bool(item.get("rogue_ap_eap_fails_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_wifi6e_wpa3_enterprise_eap_tls_rogue_ap_wips_auditor",
        "standards": ["NIST SP 800-153 (Wireless)", "Wi-Fi Alliance WPA3-Enterprise / 802.11w"],
        "total_profiles": len(results),
        "critical_profiles": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Wi-Fi 6E / WPA3-Enterprise EAP-TLS, PMF & WIPS Rogue-AP Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **WLAN Profiles Audited:** {report['total_profiles']} ({report['critical_profiles']} critical)",
        "",
        "| WLAN Profile | Platform | WPA3 EAP-TLS | 802.11w PMF | WIPS Rogue | Dyn VLAN | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['wlan_site_profile']} | {r['wlan_platform']} | "
            f"{'Yes' if r['wpa3_ent_eaptls_no_psk_peap'] else 'No'} | "
            f"{'Yes' if r['pmf_80211w_required'] else 'No'} | "
            f"{'Yes' if r['wips_rogue_ap_auto_contained'] else 'No'} | "
            f"{'Yes' if r['dynamic_vlan_role_isolated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/wifi-wpa3-eaptls-pmf-wips-guard/audit")
async def api_audit_wifi_wpa3(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_wifi_wpa3_eaptls_wips(body.get("items"))


@router.post("/network/wifi-wpa3-eaptls-pmf-wips-guard.md", response_class=PlainTextResponse)
async def md_audit_wifi_wpa3(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_wifi_wpa3_eaptls_wips(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

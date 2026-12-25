"""Enterprise Guest Wi-Fi Captive Portal, L2 Client Isolation & Bandwidth-QoS Auditor.

Evaluates guest wireless networks (Cisco Catalyst 9800, Aruba Central, Meraki,
UniFi) for strict L2 client-to-client isolation, zero RFC 1918 corp-LAN
reachability, dedicated guest NAT public IP (protecting corp IP reputation),
per-client bandwidth/session caps + AUP portal, and SIEM NAT-translation logging.
Aligned with PCI-DSS v4.0.1 Req 1.3, NIST SP 800-153, and CIS Controls v8 (12.6).
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_GUEST_WIFI = [
    ("guest_ssid", "Enterprise guest wireless SSID or campus site cohort", "text"),
    ("wlan_platform", "WLAN Platform (Cisco Catalyst 9800, Aruba Central, Meraki, UniFi)", "text"),
    ("l2_client_isolation_on", "Strict L2 wireless client-to-client isolation blocks peer ARP/lateral scans", "bool"),
    ("zero_rfc1918_corp_access", "Guest VLAN firewall denies all RFC 1918 corporate LAN & management subnets", "bool"),
    ("dedicated_guest_nat_ip", "Guest egress NATs to a dedicated non-corporate public IP (reputation isolation)", "bool"),
    ("qos_bandwidth_and_aup_portal", "Per-client bandwidth/session QoS caps and AUP captive portal enforced", "bool"),
    ("guest_nat_logs_siem", "Guest DHCP leases and NAT translation logs retained in SIEM for abuse traceability", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified guest Wi-Fi client isolation & egress-NAT findings", "text"),
]

_DEMO_GUEST = [
    {
        "guest_ssid": "Corp-Visitor-Guest-DMZ",
        "wlan_platform": "Cisco Catalyst 9800 + Dedicated DMZ Guest Anchor & ISP NAT",
        "l2_client_isolation_on": True,
        "zero_rfc1918_corp_access": True,
        "dedicated_guest_nat_ip": True,
        "qos_bandwidth_and_aup_portal": True,
        "guest_nat_logs_siem": True,
    },
    {
        "guest_ssid": "Branch-Open-Guest-Shared-LAN",
        "wlan_platform": "Flat VLAN Guest SSID Sharing Corp NAT IP (No Client Isolation)",
        "l2_client_isolation_on": False,
        "zero_rfc1918_corp_access": False,
        "dedicated_guest_nat_ip": False,
        "qos_bandwidth_and_aup_portal": False,
        "guest_nat_logs_siem": False,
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


def audit_guest_wifi_client_isolation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_GUEST
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_rfc1918_corp_access", False):
            risk += 30
            notes.append("Guest Wi-Fi can reach internal RFC 1918 corporate or management subnets")
        if not item.get("l2_client_isolation_on", False):
            risk += 25
            notes.append("Missing L2 client isolation allows malicious guests to attack nearby visitor laptops")
        if not item.get("dedicated_guest_nat_ip", False):
            risk += 20
            notes.append("Guest traffic shares corporate public NAT IP (spam/blocklist reputation risk)")
        if not item.get("qos_bandwidth_and_aup_portal", False):
            risk += 15
            notes.append("Missing per-client bandwidth QoS cap or AUP captive-portal session limit")
        if not item.get("guest_nat_logs_siem", False):
            risk += 10
            notes.append("Guest DHCP/NAT translation logs not retained in SIEM for abuse response")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "guest_ssid": str(item.get("guest_ssid", "unknown")),
            "wlan_platform": str(item.get("wlan_platform", "unknown")),
            "l2_client_isolation_on": bool(item.get("l2_client_isolation_on", False)),
            "zero_rfc1918_corp_access": bool(item.get("zero_rfc1918_corp_access", False)),
            "dedicated_guest_nat_ip": bool(item.get("dedicated_guest_nat_ip", False)),
            "qos_bandwidth_and_aup_portal": bool(item.get("qos_bandwidth_and_aup_portal", False)),
            "guest_nat_logs_siem": bool(item.get("guest_nat_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_branch_guest_wifi_captive_portal_client_isolation_auditor",
        "standards": ["PCI-DSS v4.0.1 Req 1.3", "NIST SP 800-153", "CIS Controls v8 (12.6)"],
        "total_ssids": len(results),
        "critical_ssids": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Guest Wi-Fi Captive Portal, L2 Client Isolation & Bandwidth-QoS Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Guest SSIDs Audited:** {report['total_ssids']} ({report['critical_ssids']} critical)",
        "",
        "| Guest SSID | Platform | Client Iso | No Corp LAN | Ded NAT IP | QoS/AUP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['guest_ssid']} | {r['wlan_platform']} | "
            f"{'Yes' if r['l2_client_isolation_on'] else 'No'} | "
            f"{'Yes' if r['zero_rfc1918_corp_access'] else 'No'} | "
            f"{'Yes' if r['dedicated_guest_nat_ip'] else 'No'} | "
            f"{'Yes' if r['qos_bandwidth_and_aup_portal'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/guest-wifi-client-iso-captive/audit")
async def api_audit_guest_wifi(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_guest_wifi_client_isolation(body.get("items"))


@router.post("/network/guest-wifi-client-iso-captive.md", response_class=PlainTextResponse)
async def md_audit_guest_wifi(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_guest_wifi_client_isolation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

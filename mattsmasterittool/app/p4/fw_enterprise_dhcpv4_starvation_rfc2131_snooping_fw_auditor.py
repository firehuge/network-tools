"""DHCPv4 Lease-Starvation & Rogue-Server Snooping (RFC 2131) Access-Layer Security Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_DHCPV4_STARVATION_RFC2131_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("dhcp_snooping_enabled", "DHCPv4 snooping enabled on all user/access VLANs", "bool"),
    ("mac_chaddr_verify_enabled", "DHCPv4 source-MAC vs. CHADDR verification enforced", "bool"),
    ("dhcp_pps_rate_limited", "Untrusted access-port DHCPv4 packet rate limit (pps)", "int"),
    ("dai_linked_to_binding_db", "Dynamic ARP Inspection (DAI) linked to DHCP snooping binding DB", "bool"),
    ("rogue_dhcp_alerted_siem", "Blocked rogue DHCP OFFER/ACK & starvation bursts alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_dhcpv4_starvation_rfc2131_records() -> list[dict[str, Any]]:
    return [{'device': 'acc-sw-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.151', 'zone': 'corp-access', 'dhcp_snooping_enabled': True, 'mac_chaddr_verify_enabled': True, 'dhcp_pps_rate_limited': 10, 'dai_linked_to_binding_db': True, 'rogue_dhcp_alerted_siem': True}, {'device': 'acc-sw-02.example.org', 'vendor': 'Arista EOS', 'mgmt_ip': '198.51.100.152', 'zone': 'guest-vlan', 'dhcp_snooping_enabled': False, 'mac_chaddr_verify_enabled': False, 'dhcp_pps_rate_limited': 500, 'dai_linked_to_binding_db': False, 'rogue_dhcp_alerted_siem': False}, {'device': 'branch-sw-03.example.net', 'vendor': 'Juniper Junos', 'mgmt_ip': '203.0.113.153', 'zone': 'branch-lan', 'dhcp_snooping_enabled': True, 'mac_chaddr_verify_enabled': True, 'dhcp_pps_rate_limited': 15, 'dai_linked_to_binding_db': True, 'rogue_dhcp_alerted_siem': True}, {'device': 'lab-sw-04.example.com', 'vendor': 'FortiSwitch', 'mgmt_ip': '192.0.2.154', 'zone': 'iot-vlan', 'dhcp_snooping_enabled': True, 'mac_chaddr_verify_enabled': False, 'dhcp_pps_rate_limited': 50, 'dai_linked_to_binding_db': False, 'rogue_dhcp_alerted_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("dhcp_snooping_enabled")):
        passed += 1
    else:
        findings.append({"control": "dhcp_snooping_enabled", "issue": "Without DHCPv4 snooping, rogue DHCP servers hand out attacker-controlled gateways and DNS", "remediation": "Enable DHCPv4 snooping on every access VLAN and trust only authorized DHCP server uplinks"})
    if bool(rec.get("mac_chaddr_verify_enabled")):
        passed += 1
    else:
        findings.append({"control": "mac_chaddr_verify_enabled", "issue": "Tools like Yersinia exhaust DHCP pools by randomizing CHADDR from a single spoofed MAC", "remediation": "Enable ip dhcp snooping verify mac-address so source MAC must match DHCP CHADDR"})
    if 1 <= rec.get("dhcp_pps_rate_limited", 9999) <= 15:
        passed += 1
    else:
        findings.append({"control": "dhcp_pps_rate_limited", "issue": "Unbounded DHCP DISCOVER floods from access ports cause pool starvation and switch CPU DoS", "remediation": "Rate-limit DHCPv4 packets on untrusted access switchports to <= 15 pps"})
    if bool(rec.get("dai_linked_to_binding_db")):
        passed += 1
    else:
        findings.append({"control": "dai_linked_to_binding_db", "issue": "DHCP snooping without DAI still allows ARP spoofing MITM after lease assignment", "remediation": "Enable Dynamic ARP Inspection (DAI) validated against the DHCPv4 snooping binding table"})
    if bool(rec.get("rogue_dhcp_alerted_siem")):
        passed += 1
    else:
        findings.append({"control": "rogue_dhcp_alerted_siem", "issue": "Silent snooping drops hide active L2 rogue-gateway attacks on corporate VLANs", "remediation": "Alert SIEM on every blocked untrusted DHCP OFFER/ACK and snooping rate-limit errdisable"})

    total = 5
    score = int(round((passed / total) * 100)) if total else 100
    if score == 100:
        risk_level = "low"
    elif score >= 80:
        risk_level = "medium"
    elif score >= 40:
        risk_level = "high"
    else:
        risk_level = "critical"
    out = dict(rec)
    out.update({
        "passed_controls": passed,
        "total_controls": total,
        "score": score,
        "risk_level": risk_level,
        "findings_count": len(findings),
        "findings": findings,
    })
    return out


def audit_dhcpv4_starvation_rfc2131(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_dhcpv4_starvation_rfc2131_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV132C",
        "title": "DHCPv4 Lease-Starvation & Rogue-Server Snooping (RFC 2131) Access-Layer Security Auditor",
        "device_count": len(items),
        "average_score": avg_score,
        "critical_count": critical_count,
        "high_count": high_count,
        "items": items,
    }


def _render_markdown(result: dict[str, Any]) -> str:
    lines = [
        f"# {result['title']}",
        "",
        f"- **Devices Audited:** {result['device_count']}",
        f"- **Average Score:** {result['average_score']}%",
        f"- **Critical / High:** {result['critical_count']} / {result['high_count']}",
        "",
        "| Device | Vendor | IP | Zone | Score | Risk | Findings |",
        "| --- | --- | --- | --- | ---: | --- | ---: |",
    ]
    for it in result["items"]:
        lines.append(
            f"| {it['device']} | {it['vendor']} | {it['mgmt_ip']} | {it['zone']} | {it['score']}% | {it['risk_level']} | {it['findings_count']} |"
        )
    return "\n".join(lines) + "\n"


@router.get("/network/dhcpv4-starvation-rfc2131-sec", response_class=HTMLResponse)
async def page_fwv132c(request: Request) -> HTMLResponse:
    res = audit_dhcpv4_starvation_rfc2131()
    rows = []
    for it in res["items"]:
        rows.append(
            "<tr>"
            f"<td>{it['device']}</td>"
            f"<td>{it['vendor']}</td>"
            f"<td>{it['mgmt_ip']}</td>"
            f"<td>{it['zone']}</td>"
            f"<td>{it['score']}%</td>"
            f"<td>{it['risk_level']}</td>"
            f"<td>{it['findings_count']}</td>"
            "</tr>"
        )
    html = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{res['title']}</title></head><body>"
        f"<h1>{res['title']}</h1>"
        f"<p>Devices: {res['device_count']} | Average Score: {res['average_score']}%</p>"
        "<table><thead><tr>"
        "<th scope=\"col\">Device</th><th scope=\"col\">Vendor</th>"
        "<th scope=\"col\">IP</th><th scope=\"col\">Zone</th>"
        "<th scope=\"col\">Score</th><th scope=\"col\">Risk</th>"
        "<th scope=\"col\">Findings</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(content=html)


@router.get("/network/dhcpv4-starvation-rfc2131-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv132c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_dhcpv4_starvation_rfc2131()))


@router.post("/api/v1/network/dhcpv4-starvation-rfc2131-sec/audit")
async def api_audit_fwv132c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_dhcpv4_starvation_rfc2131(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

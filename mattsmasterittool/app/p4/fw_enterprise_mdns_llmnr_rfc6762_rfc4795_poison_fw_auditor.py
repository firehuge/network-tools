"""mDNS (RFC 6762) & LLMNR (RFC 4795) Link-Local Multicast Poisoning & Perimeter-Leak Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_MDNS_LLMNR_RFC6762_RFC4795_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("llmnr_udp5355_blocked", "LLMNR (UDP 5355, RFC 4795) blocked on corporate VLANs and firewalls", "bool"),
    ("mdns_perimeter_leak_blocked", "mDNS (UDP 5353, RFC 6762) blocked from crossing L3/WAN boundaries", "bool"),
    ("mdns_reflector_allowlisted", "Inter-VLAN mDNS gateways/reflectors allowlist only explicit AirPrint/Cast services", "bool"),
    ("nbns_udp137_blocked", "Legacy NetBIOS Name Service (UDP 137) blocked alongside LLMNR", "bool"),
    ("multicast_poison_siem", "Rogue LLMNR/mDNS/NBNS Responder bursts alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_mdns_llmnr_rfc6762_rfc4795_records() -> list[dict[str, Any]]:
    return [{'device': 'core-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.11', 'zone': 'corp-lan', 'llmnr_udp5355_blocked': True, 'mdns_perimeter_leak_blocked': True, 'mdns_reflector_allowlisted': True, 'nbns_udp137_blocked': True, 'multicast_poison_siem': True}, {'device': 'branch-sw-02.example.org', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '198.51.100.12', 'zone': 'branch-lan', 'llmnr_udp5355_blocked': False, 'mdns_perimeter_leak_blocked': False, 'mdns_reflector_allowlisted': False, 'nbns_udp137_blocked': False, 'multicast_poison_siem': False}, {'device': 'hq-fw-03.example.net', 'vendor': 'FortiOS', 'mgmt_ip': '203.0.113.13', 'zone': 'dmz-edge', 'llmnr_udp5355_blocked': True, 'mdns_perimeter_leak_blocked': True, 'mdns_reflector_allowlisted': True, 'nbns_udp137_blocked': True, 'multicast_poison_siem': True}, {'device': 'campus-sw-04.example.com', 'vendor': 'Arista EOS', 'mgmt_ip': '192.0.2.14', 'zone': 'guest-lan', 'llmnr_udp5355_blocked': True, 'mdns_perimeter_leak_blocked': True, 'mdns_reflector_allowlisted': False, 'nbns_udp137_blocked': False, 'multicast_poison_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("llmnr_udp5355_blocked")):
        passed += 1
    else:
        findings.append({"control": "llmnr_udp5355_blocked", "issue": "LLMNR enables trivial Responder NTLMv2 hash capture on internal corporate subnets", "remediation": "Block UDP 5355 (224.0.0.252 / ff02::1:3) at access switches and disable LLMNR via policy"})
    if bool(rec.get("mdns_perimeter_leak_blocked")):
        passed += 1
    else:
        findings.append({"control": "mdns_perimeter_leak_blocked", "issue": "Exposed UDP 5353 leaks internal hostnames/services and enables 10x UDP reflection DDoS", "remediation": "Drop UDP 5353 (224.0.0.251 / ff02::fb) on all WAN, DMZ, and untrusted L3 boundaries"})
    if bool(rec.get("mdns_reflector_allowlisted")):
        passed += 1
    else:
        findings.append({"control": "mdns_reflector_allowlisted", "issue": "Unfiltered mDNS reflectors bridge poisoning and discovery across segmented corporate VLANs", "remediation": "Restrict mDNS reflectors to explicit service-type allowlists and disable on server VLANs"})
    if bool(rec.get("nbns_udp137_blocked")):
        passed += 1
    else:
        findings.append({"control": "nbns_udp137_blocked", "issue": "Blocking LLMNR while leaving NBNS UDP 137 open still permits Responder credential capture", "remediation": "Block UDP 137 NetBIOS broadcast/multicast name resolution on corporate and DMZ segments"})
    if bool(rec.get("multicast_poison_siem")):
        passed += 1
    else:
        findings.append({"control": "multicast_poison_siem", "issue": "Unmonitored UDP 5355/5353/137 reply spikes hide active internal credential-harvesting tools", "remediation": "Alert SIEM on anomalous UDP 5355/5353/137 reply bursts from non-infrastructure hosts"})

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


def audit_mdns_llmnr_rfc6762_rfc4795(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_mdns_llmnr_rfc6762_rfc4795_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV135A",
        "title": "mDNS (RFC 6762) & LLMNR (RFC 4795) Link-Local Multicast Poisoning & Perimeter-Leak Firewall Auditor",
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


@router.get("/network/mdns-llmnr-rfc6762-rfc4795-sec", response_class=HTMLResponse)
async def page_fwv135a(request: Request) -> HTMLResponse:
    res = audit_mdns_llmnr_rfc6762_rfc4795()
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


@router.get("/network/mdns-llmnr-rfc6762-rfc4795-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv135a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_mdns_llmnr_rfc6762_rfc4795()))


@router.post("/api/v1/network/mdns-llmnr-rfc6762-rfc4795-sec/audit")
async def api_audit_fwv135a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_mdns_llmnr_rfc6762_rfc4795(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

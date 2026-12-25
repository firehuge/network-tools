"""IPv4 IP Options (RFC 7126 / BCP 186) LSRR/SSRR Source-Routing & Record-Route Drop Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_IPV4_IP_OPTIONS_RFC7126_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("lsrr_ssrr_dropped", "IPv4 Loose/Strict Source Routing (LSRR/SSRR) dropped at edge", "bool"),
    ("record_route_timestamp_dropped", "Record-Route (7) & Timestamp (68) options dropped on untrusted ingress", "bool"),
    ("router_alert_scoped_igmp_rsvp", "IPv4 Router-Alert (RFC 2113 / option 148) restricted to authorized local links", "bool"),
    ("ip_options_cpu_punt_policed", "Control-plane CoPP polices any permitted IP-option packets", "bool"),
    ("ip_options_drop_siem", "Blocked IPv4 source-route & IP-option anomalies alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_ipv4_ip_options_rfc7126_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.131', 'zone': 'inet-edge', 'lsrr_ssrr_dropped': True, 'record_route_timestamp_dropped': True, 'router_alert_scoped_igmp_rsvp': True, 'ip_options_cpu_punt_policed': True, 'ip_options_drop_siem': True}, {'device': 'branch-rtr-02.example.org', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '198.51.100.132', 'zone': 'branch-wan', 'lsrr_ssrr_dropped': False, 'record_route_timestamp_dropped': False, 'router_alert_scoped_igmp_rsvp': False, 'ip_options_cpu_punt_policed': False, 'ip_options_drop_siem': False}, {'device': 'core-fw-03.example.net', 'vendor': 'FortiOS', 'mgmt_ip': '203.0.113.133', 'zone': 'dmz-wan', 'lsrr_ssrr_dropped': True, 'record_route_timestamp_dropped': True, 'router_alert_scoped_igmp_rsvp': True, 'ip_options_cpu_punt_policed': True, 'ip_options_drop_siem': True}, {'device': 'peering-rtr-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.134', 'zone': 'partner-wan', 'lsrr_ssrr_dropped': True, 'record_route_timestamp_dropped': False, 'router_alert_scoped_igmp_rsvp': False, 'ip_options_cpu_punt_policed': True, 'ip_options_drop_siem': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("lsrr_ssrr_dropped")):
        passed += 1
    else:
        findings.append({"control": "lsrr_ssrr_dropped", "issue": "IPv4 source-routing options (131/137) let attackers bypass perimeter ACLs and spoof asymmetric return paths", "remediation": "Drop all IPv4 LSRR (option 131) and SSRR (option 137) packets in hardware at all L3 edges"})
    if bool(rec.get("record_route_timestamp_dropped")):
        passed += 1
    else:
        findings.append({"control": "record_route_timestamp_dropped", "issue": "IPv4 Record-Route and Timestamp options leak internal topology hops and force slow-path CPU punts", "remediation": "Drop IPv4 Record-Route (7) and Timestamp (68) options on untrusted internet/partner interfaces"})
    if bool(rec.get("router_alert_scoped_igmp_rsvp")):
        passed += 1
    else:
        findings.append({"control": "router_alert_scoped_igmp_rsvp", "issue": "Unfiltered IPv4 Router-Alert options punt external packets to router control-plane CPU (RFC 6398 DoS)", "remediation": "Drop IPv4 Router-Alert (option 148) at external edges except explicitly authorized RSVP/IGMP links"})
    if bool(rec.get("ip_options_cpu_punt_policed")):
        passed += 1
    else:
        findings.append({"control": "ip_options_cpu_punt_policed", "issue": "Unpoliced IP-option slow-path punts exhaust router/firewall management CPU", "remediation": "Enforce strict CoPP rate-limiting on IP-option packets across all border routers"})
    if bool(rec.get("ip_options_drop_siem")):
        passed += 1
    else:
        findings.append({"control": "ip_options_drop_siem", "issue": "Silent IP-option drops hide active L3 firewall-evasion reconnaissance", "remediation": "Log and alert blocked IPv4 LSRR/SSRR and abnormal IP-option bursts to SIEM"})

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


def audit_ipv4_ip_options_rfc7126(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_ipv4_ip_options_rfc7126_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV132A",
        "title": "IPv4 IP Options (RFC 7126 / BCP 186) LSRR/SSRR Source-Routing & Record-Route Drop Firewall Auditor",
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


@router.get("/network/ipv4-ip-options-rfc7126-sec", response_class=HTMLResponse)
async def page_fwv132a(request: Request) -> HTMLResponse:
    res = audit_ipv4_ip_options_rfc7126()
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


@router.get("/network/ipv4-ip-options-rfc7126-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv132a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_ipv4_ip_options_rfc7126()))


@router.post("/api/v1/network/ipv4-ip-options-rfc7126-sec/audit")
async def api_audit_fwv132a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_ipv4_ip_options_rfc7126(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

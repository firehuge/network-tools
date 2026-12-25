"""IPv6 RA-Guard (RFC 6105 / RFC 7113) Extension-Header & Fragmentation-Bypass Switch/Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_IPV6_RAGUARD_RFC7113_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("raguard_enabled_access_ports", "IPv6 RA-Guard enabled on all host/access ports", "bool"),
    ("rfc7113_frag_ra_dropped", "RFC 7113 fragmented / ext-header-chained RAs dropped", "bool"),
    ("router_role_ports_allowlisted", "Router-role RA-Guard ports restricted to authorized uplinks", "bool"),
    ("ra_prefix_and_src_validated", "Allowed RA source link-local & prefix list enforced", "bool"),
    ("rogue_ra_alerted_siem", "Blocked rogue IPv6 RA attempts alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_ipv6_raguard_rfc7113_records() -> list[dict[str, Any]]:
    return [{'device': 'dist-sw-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.41', 'zone': 'campus-access', 'raguard_enabled_access_ports': True, 'rfc7113_frag_ra_dropped': True, 'router_role_ports_allowlisted': True, 'ra_prefix_and_src_validated': True, 'rogue_ra_alerted_siem': True}, {'device': 'edge-sw-02.example.org', 'vendor': 'Arista EOS', 'mgmt_ip': '198.51.100.42', 'zone': 'server-vlan', 'raguard_enabled_access_ports': False, 'rfc7113_frag_ra_dropped': False, 'router_role_ports_allowlisted': False, 'ra_prefix_and_src_validated': False, 'rogue_ra_alerted_siem': False}, {'device': 'dmz-fw-03.example.net', 'vendor': 'FortiOS', 'mgmt_ip': '203.0.113.43', 'zone': 'dmz-l2', 'raguard_enabled_access_ports': True, 'rfc7113_frag_ra_dropped': True, 'router_role_ports_allowlisted': True, 'ra_prefix_and_src_validated': True, 'rogue_ra_alerted_siem': True}, {'device': 'branch-sw-04.example.com', 'vendor': 'Juniper Junos', 'mgmt_ip': '192.0.2.44', 'zone': 'branch-lan', 'raguard_enabled_access_ports': True, 'rfc7113_frag_ra_dropped': False, 'router_role_ports_allowlisted': True, 'ra_prefix_and_src_validated': False, 'rogue_ra_alerted_siem': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("raguard_enabled_access_ports")):
        passed += 1
    else:
        findings.append({"control": "raguard_enabled_access_ports", "issue": "Rogue ICMPv6 Router Advertisements hijack default gateways and DNS across L2 VLANs", "remediation": "Enable IPv6 RA-Guard in host-role mode on every non-router access switchport"})
    if bool(rec.get("rfc7113_frag_ra_dropped")):
        passed += 1
    else:
        findings.append({"control": "rfc7113_frag_ra_dropped", "issue": "Attackers split ICMPv6 RAs across IPv6 fragments or long extension chains to bypass naive RA-Guard", "remediation": "Drop IPv6 fragments whose first fragment lacks the complete upper-layer header (RFC 7113 / RFC 6980)"})
    if bool(rec.get("router_role_ports_allowlisted")):
        passed += 1
    else:
        findings.append({"control": "router_role_ports_allowlisted", "issue": "Broad router-role port assignments allow rogue routers on trunk or server ports", "remediation": "Restrict RA-Guard router-role policy exclusively to authorized gateway uplinks"})
    if bool(rec.get("ra_prefix_and_src_validated")):
        passed += 1
    else:
        findings.append({"control": "ra_prefix_and_src_validated", "issue": "Validating only port role without prefix/source checks misses compromised gateway interfaces", "remediation": "Bind RA-Guard policies to expected router link-local source addresses and advertised prefixes"})
    if bool(rec.get("rogue_ra_alerted_siem")):
        passed += 1
    else:
        findings.append({"control": "rogue_ra_alerted_siem", "issue": "Silent RA-Guard drops hide active L2 MITM attempts on corporate VLANs", "remediation": "Forward all RA-Guard and RFC 7113 fragmentation-evasion violations to SIEM"})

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


def audit_ipv6_raguard_rfc7113(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_ipv6_raguard_rfc7113_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV129D",
        "title": "IPv6 RA-Guard (RFC 6105 / RFC 7113) Extension-Header & Fragmentation-Bypass Switch/Firewall Auditor",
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


@router.get("/network/ipv6-raguard-rfc7113-sec", response_class=HTMLResponse)
async def page_fwv129d(request: Request) -> HTMLResponse:
    res = audit_ipv6_raguard_rfc7113()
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


@router.get("/network/ipv6-raguard-rfc7113-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv129d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_ipv6_raguard_rfc7113()))


@router.post("/api/v1/network/ipv6-raguard-rfc7113-sec/audit")
async def api_audit_fwv129d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_ipv6_raguard_rfc7113(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""Router Control-Plane Protection (CoPP / RFC 6192) Receive-Path ACL & Punt-Policing Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_COPP_RFC6192_RECEIVE_ACL_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("copp_policy_applied", "RFC 6192 CoPP service-policy applied to control-plane receive path", "bool"),
    ("receive_acl_peer_scoped", "Receive-path ACL restricts BGP/SSH/SNMP to explicit peer/mgmt prefixes", "bool"),
    ("ttl_expiry_glean_policed", "TTL-expired, ARP glean, and IP-option CPU punts strictly policed", "bool"),
    ("routing_class_priority_queue", "Authenticated routing protocols (BGP/OSPF/BFD) isolated in priority queue", "bool"),
    ("copp_drop_counter_siem", "CoPP class drop spikes and CPU-punt anomalies alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_copp_rfc6192_receive_acl_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-rtr-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.171', 'zone': 'inet-border', 'copp_policy_applied': True, 'receive_acl_peer_scoped': True, 'ttl_expiry_glean_policed': True, 'routing_class_priority_queue': True, 'copp_drop_counter_siem': True}, {'device': 'wan-rtr-02.example.org', 'vendor': 'Arista EOS', 'mgmt_ip': '198.51.100.172', 'zone': 'wan-core', 'copp_policy_applied': False, 'receive_acl_peer_scoped': False, 'ttl_expiry_glean_policed': False, 'routing_class_priority_queue': False, 'copp_drop_counter_siem': False}, {'device': 'peering-rtr-03.example.net', 'vendor': 'Juniper Junos', 'mgmt_ip': '203.0.113.173', 'zone': 'ixp-edge', 'copp_policy_applied': True, 'receive_acl_peer_scoped': True, 'ttl_expiry_glean_policed': True, 'routing_class_priority_queue': True, 'copp_drop_counter_siem': True}, {'device': 'branch-rtr-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.174', 'zone': 'branch-wan', 'copp_policy_applied': True, 'receive_acl_peer_scoped': False, 'ttl_expiry_glean_policed': True, 'routing_class_priority_queue': False, 'copp_drop_counter_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("copp_policy_applied")):
        passed += 1
    else:
        findings.append({"control": "copp_policy_applied", "issue": "Without CoPP, transit-interface traffic floods directly starve the router CPU and drop BGP/OSPF adjacencies", "remediation": "Attach an explicit RFC 6192 CoPP policy-map to the control-plane receive path on every L3 edge"})
    if bool(rec.get("receive_acl_peer_scoped")):
        passed += 1
    else:
        findings.append({"control": "receive_acl_peer_scoped", "issue": "Open receive-path ACLs expose routing daemons and management ports to internet-wide floods", "remediation": "Restrict control-plane receive ACLs to authorized BGP peers, OOB bastion, and NMS prefixes"})
    if bool(rec.get("ttl_expiry_glean_policed")):
        passed += 1
    else:
        findings.append({"control": "ttl_expiry_glean_policed", "issue": "Unpoliced traceroute TTL=1 and ARP-glean storms exhaust router CPU during L3 scans", "remediation": "Police TTL-expiry, glean, and exception punt queues to low-priority CIR caps"})
    if bool(rec.get("routing_class_priority_queue")):
        passed += 1
    else:
        findings.append({"control": "routing_class_priority_queue", "issue": "Mixing BFD/BGP with default punt traffic causes cascading session flaps under DDoS", "remediation": "Assign authenticated BGP/OSPF/BFD traffic to a dedicated high-priority CoPP class"})
    if bool(rec.get("copp_drop_counter_siem")):
        passed += 1
    else:
        findings.append({"control": "copp_drop_counter_siem", "issue": "Unmonitored CoPP drops mask ongoing control-plane DoS attacks until routing collapses", "remediation": "Export CoPP hardware drop counters via telemetry/SNMP and alert SIEM on sustained spikes"})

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


def audit_copp_rfc6192_receive_acl(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_copp_rfc6192_receive_acl_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV133A",
        "title": "Router Control-Plane Protection (CoPP / RFC 6192) Receive-Path ACL & Punt-Policing Firewall Auditor",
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


@router.get("/network/copp-rfc6192-receive-acl-sec", response_class=HTMLResponse)
async def page_fwv133a(request: Request) -> HTMLResponse:
    res = audit_copp_rfc6192_receive_acl()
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


@router.get("/network/copp-rfc6192-receive-acl-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv133a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_copp_rfc6192_receive_acl()))


@router.post("/api/v1/network/copp-rfc6192-receive-acl-sec/audit")
async def api_audit_fwv133a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_copp_rfc6192_receive_acl(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

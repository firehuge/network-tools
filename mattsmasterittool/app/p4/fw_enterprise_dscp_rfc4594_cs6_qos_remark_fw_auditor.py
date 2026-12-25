"""DiffServ DSCP / CS6 Network-Control Remarking (RFC 4594 / RFC 2474) QoS Queue-Starvation Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_DSCP_RFC4594_CS6_QOS_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("untrusted_dscp_bleached", "Untrusted internet/guest ingress DSCP bleached to DF (0)", "bool"),
    ("cs6_cs7_reserved_control", "DSCP CS6/CS7 restricted exclusively to authorized routing control plane", "bool"),
    ("ef_priority_queue_policed", "EF (46) strict-priority LLQ queue policed to prevent starvation", "bool"),
    ("trust_boundary_explicit", "DiffServ trust boundary explicitly defined on access/edge ports", "bool"),
    ("qos_remark_drops_siem", "Excessive CS6/EF policing drops alerted to SIEM/NMS", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_dscp_rfc4594_cs6_qos_records() -> list[dict[str, Any]]:
    return [{'device': 'wan-edge-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.81', 'zone': 'inet-edge', 'untrusted_dscp_bleached': True, 'cs6_cs7_reserved_control': True, 'ef_priority_queue_policed': True, 'trust_boundary_explicit': True, 'qos_remark_drops_siem': True}, {'device': 'branch-gw-02.example.org', 'vendor': 'FortiOS', 'mgmt_ip': '198.51.100.82', 'zone': 'branch-wan', 'untrusted_dscp_bleached': False, 'cs6_cs7_reserved_control': False, 'ef_priority_queue_policed': False, 'trust_boundary_explicit': False, 'qos_remark_drops_siem': False}, {'device': 'core-fw-03.example.net', 'vendor': 'PAN-OS', 'mgmt_ip': '203.0.113.83', 'zone': 'dc-wan', 'untrusted_dscp_bleached': True, 'cs6_cs7_reserved_control': True, 'ef_priority_queue_policed': True, 'trust_boundary_explicit': True, 'qos_remark_drops_siem': True}, {'device': 'peering-rtr-04.example.com', 'vendor': 'VyOS', 'mgmt_ip': '192.0.2.84', 'zone': 'partner-wan', 'untrusted_dscp_bleached': True, 'cs6_cs7_reserved_control': False, 'ef_priority_queue_policed': True, 'trust_boundary_explicit': False, 'qos_remark_drops_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("untrusted_dscp_bleached")):
        passed += 1
    else:
        findings.append({"control": "untrusted_dscp_bleached", "issue": "Trusting external DSCP markings lets attackers flood CS6/EF queues and starve BGP/OSPF/VoIP", "remediation": "Remark all untrusted internet and guest ingress traffic to DSCP DF (0) at perimeter edges"})
    if bool(rec.get("cs6_cs7_reserved_control")):
        passed += 1
    else:
        findings.append({"control": "cs6_cs7_reserved_control", "issue": "User or partner data marked CS6 preempts routing keepalives and triggers BGP/BFD flaps", "remediation": "Restrict DSCP CS6/CS7 to locally originated routing protocols and remark unauthorized CS6/CS7"})
    if bool(rec.get("ef_priority_queue_policed")):
        passed += 1
    else:
        findings.append({"control": "ef_priority_queue_policed", "issue": "Unpoliced EF priority queues allow spoofed VoIP bursts to starve all lower-class traffic", "remediation": "Police EF (DSCP 46) strict-priority queues to <= 30% of interface bandwidth"})
    if bool(rec.get("trust_boundary_explicit")):
        passed += 1
    else:
        findings.append({"control": "trust_boundary_explicit", "issue": "Implicit QoS trust on access switchports allows compromised endpoints to hijack WAN QoS", "remediation": "Enforce explicit DiffServ trust boundaries at access switchports and WAN peering edges"})
    if bool(rec.get("qos_remark_drops_siem")):
        passed += 1
    else:
        findings.append({"control": "qos_remark_drops_siem", "issue": "Unmonitored priority-queue drops hide QoS-based control-plane DoS attempts", "remediation": "Export per-class QoS policer drop counters and CS6/EF anomalies to NMS/SIEM"})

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


def audit_dscp_rfc4594_cs6_qos(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_dscp_rfc4594_cs6_qos_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV130D",
        "title": "DiffServ DSCP / CS6 Network-Control Remarking (RFC 4594 / RFC 2474) QoS Queue-Starvation Auditor",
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


@router.get("/network/dscp-rfc4594-cs6-qos-sec", response_class=HTMLResponse)
async def page_fwv130d(request: Request) -> HTMLResponse:
    res = audit_dscp_rfc4594_cs6_qos()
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


@router.get("/network/dscp-rfc4594-cs6-qos-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv130d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_dscp_rfc4594_cs6_qos()))


@router.post("/api/v1/network/dscp-rfc4594-cs6-qos-sec/audit")
async def api_audit_fwv130d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_dscp_rfc4594_cs6_qos(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

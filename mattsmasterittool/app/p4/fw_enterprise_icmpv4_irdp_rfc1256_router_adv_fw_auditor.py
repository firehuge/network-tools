"""ICMPv4 IRDP Router-Advertisement/Solicitation (RFC 1256) Spoof & Redirect Drop Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_ICMPV4_IRDP_RFC1256_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("icmp_type9_adv_dropped", "ICMPv4 Type 9 Router Advertisement dropped at FW/L3", "bool"),
    ("icmp_type10_sol_dropped", "ICMPv4 Type 10 Router Solicitation dropped at FW/L3", "bool"),
    ("icmp_type5_redirect_dropped", "ICMPv4 Type 5 Redirect disabled & dropped on ingress", "bool"),
    ("irdp_service_disabled", "Router/FW IRDP protocol service explicitly disabled", "bool"),
    ("spoof_irdp_logged_siem", "Dropped ICMPv4 Type 5/9/10 spoof attempts logged to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_icmpv4_irdp_rfc1256_records() -> list[dict[str, Any]]:
    return [{'device': 'campus-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.201', 'zone': 'corp-lan', 'icmp_type9_adv_dropped': True, 'icmp_type10_sol_dropped': True, 'icmp_type5_redirect_dropped': True, 'irdp_service_disabled': True, 'spoof_irdp_logged_siem': True}, {'device': 'branch-rtr-02.example.org', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '198.51.100.202', 'zone': 'branch-lan', 'icmp_type9_adv_dropped': False, 'icmp_type10_sol_dropped': False, 'icmp_type5_redirect_dropped': False, 'irdp_service_disabled': False, 'spoof_irdp_logged_siem': False}, {'device': 'dmz-fw-03.example.net', 'vendor': 'FortiOS', 'mgmt_ip': '203.0.113.203', 'zone': 'dmz-core', 'icmp_type9_adv_dropped': True, 'icmp_type10_sol_dropped': True, 'icmp_type5_redirect_dropped': True, 'irdp_service_disabled': True, 'spoof_irdp_logged_siem': True}, {'device': 'edge-gw-04.example.com', 'vendor': 'pfSense', 'mgmt_ip': '192.0.2.204', 'zone': 'guest-vlan', 'icmp_type9_adv_dropped': True, 'icmp_type10_sol_dropped': True, 'icmp_type5_redirect_dropped': False, 'irdp_service_disabled': True, 'spoof_irdp_logged_siem': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("icmp_type9_adv_dropped")):
        passed += 1
    else:
        findings.append({"control": "icmp_type9_adv_dropped", "issue": "Permitting ICMPv4 Type 9 IRDP lets rogue hosts inject a spoofed default gateway on legacy endpoints", "remediation": "Drop ICMPv4 Type 9 (Router Advertisement) across all perimeter, DMZ, and campus interfaces"})
    if bool(rec.get("icmp_type10_sol_dropped")):
        passed += 1
    else:
        findings.append({"control": "icmp_type10_sol_dropped", "issue": "Unfiltered ICMPv4 Type 10 probes elicit legacy IRDP replies and aid L3 gateway discovery", "remediation": "Drop ICMPv4 Type 10 (Router Solicitation) and disable IRDP daemon on all routers/firewalls"})
    if bool(rec.get("icmp_type5_redirect_dropped")):
        passed += 1
    else:
        findings.append({"control": "icmp_type5_redirect_dropped", "issue": "ICMPv4 Type 5 Redirects enable on-link MITM host-route hijacking", "remediation": "Disable send/accept ICMPv4 redirects (no ip redirects) and drop Type 5 on firewall zones"})
    if bool(rec.get("irdp_service_disabled")):
        passed += 1
    else:
        findings.append({"control": "irdp_service_disabled", "issue": "Legacy IOS/Linux/BSD stacks with IRDP active advertise unauthenticated gateway preferences", "remediation": "Explicitly disable ip irdp / net.ipv4.conf.all.accept_redirects=0 across network devices"})
    if bool(rec.get("spoof_irdp_logged_siem")):
        passed += 1
    else:
        findings.append({"control": "spoof_irdp_logged_siem", "issue": "Silent drops without SIEM telemetry hide active L2/L3 MITM gateway-spoofing attempts", "remediation": "Log blocked ICMPv4 Type 5, 9, and 10 packets to SIEM for rapid lateral-movement detection"})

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


def audit_icmpv4_irdp_rfc1256(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_icmpv4_irdp_rfc1256_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV127D",
        "title": "ICMPv4 IRDP Router-Advertisement/Solicitation (RFC 1256) Spoof & Redirect Drop Firewall Auditor",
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


@router.get("/network/icmpv4-irdp-rfc1256-sec", response_class=HTMLResponse)
async def page_fwv127d(request: Request) -> HTMLResponse:
    res = audit_icmpv4_irdp_rfc1256()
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


@router.get("/network/icmpv4-irdp-rfc1256-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv127d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_icmpv4_irdp_rfc1256()))


@router.post("/api/v1/network/icmpv4-irdp-rfc1256-sec/audit")
async def api_audit_fwv127d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_icmpv4_irdp_rfc1256(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

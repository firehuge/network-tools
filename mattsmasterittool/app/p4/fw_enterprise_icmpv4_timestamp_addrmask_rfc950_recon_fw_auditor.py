"""ICMPv4 Timestamp (13/14) & Address-Mask (17/18) (RFC 950 / RFC 6918) Recon-Drop Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_ICMPV4_TIMESTAMP_ADDRMASK_RFC950_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("icmp_timestamp_13_14_dropped", "ICMPv4 Timestamp Request/Reply (Types 13/14) dropped at perimeter", "bool"),
    ("icmp_addrmask_17_18_dropped", "ICMPv4 Address-Mask Request/Reply (Types 17/18, RFC 950) dropped", "bool"),
    ("icmp_info_15_16_dropped", "ICMPv4 Information Request/Reply (Types 15/16) dropped", "bool"),
    ("pmtud_type3_code4_preserved", "Essential ICMPv4 Type 3 Code 4 (PMTUD) preserved while dropping recon types", "bool"),
    ("icmp_recon_probe_siem", "Blocked ICMPv4 Types 13-18 recon sweeps alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_icmpv4_timestamp_addrmask_rfc950_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.141', 'zone': 'inet-edge', 'icmp_timestamp_13_14_dropped': True, 'icmp_addrmask_17_18_dropped': True, 'icmp_info_15_16_dropped': True, 'pmtud_type3_code4_preserved': True, 'icmp_recon_probe_siem': True}, {'device': 'dmz-fw-02.example.org', 'vendor': 'FortiOS', 'mgmt_ip': '198.51.100.142', 'zone': 'dmz-wan', 'icmp_timestamp_13_14_dropped': False, 'icmp_addrmask_17_18_dropped': False, 'icmp_info_15_16_dropped': False, 'pmtud_type3_code4_preserved': False, 'icmp_recon_probe_siem': False}, {'device': 'hq-fw-03.example.net', 'vendor': 'Cisco FTD', 'mgmt_ip': '203.0.113.143', 'zone': 'ext-edge', 'icmp_timestamp_13_14_dropped': True, 'icmp_addrmask_17_18_dropped': True, 'icmp_info_15_16_dropped': True, 'pmtud_type3_code4_preserved': True, 'icmp_recon_probe_siem': True}, {'device': 'branch-fw-04.example.com', 'vendor': 'pfSense', 'mgmt_ip': '192.0.2.144', 'zone': 'branch-wan', 'icmp_timestamp_13_14_dropped': True, 'icmp_addrmask_17_18_dropped': True, 'icmp_info_15_16_dropped': False, 'pmtud_type3_code4_preserved': False, 'icmp_recon_probe_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("icmp_timestamp_13_14_dropped")):
        passed += 1
    else:
        findings.append({"control": "icmp_timestamp_13_14_dropped", "issue": "ICMPv4 Timestamp replies leak system clock precision for OS fingerprinting and PRNG/TOTP timing analysis", "remediation": "Block ICMPv4 Types 13 and 14 inbound and outbound on all external firewall interfaces"})
    if bool(rec.get("icmp_addrmask_17_18_dropped")):
        passed += 1
    else:
        findings.append({"control": "icmp_addrmask_17_18_dropped", "issue": "ICMPv4 Address-Mask replies disclose internal subnet masks to external reconnaissance scanners", "remediation": "Drop deprecated ICMPv4 Types 17 and 18 (RFC 6918) across all perimeter and DMZ firewalls"})
    if bool(rec.get("icmp_info_15_16_dropped")):
        passed += 1
    else:
        findings.append({"control": "icmp_info_15_16_dropped", "issue": "Deprecated ICMPv4 Types 15/16 enable legacy host discovery and firewall-rule probing", "remediation": "Drop deprecated ICMPv4 Types 15 and 16 at all L3 boundaries"})
    if bool(rec.get("pmtud_type3_code4_preserved")):
        passed += 1
    else:
        findings.append({"control": "pmtud_type3_code4_preserved", "issue": "Blanket ICMPv4 deny-all breaks Path MTU Discovery and stalls TLS/VPN handshakes", "remediation": "Permit rate-limited ICMPv4 Type 3 Code 4 (Fragmentation Needed) while blocking Types 13-18"})
    if bool(rec.get("icmp_recon_probe_siem")):
        passed += 1
    else:
        findings.append({"control": "icmp_recon_probe_siem", "issue": "Unlogged ICMPv4 recon probes hide early-stage external vulnerability scanning", "remediation": "Log and alert blocked ICMPv4 Types 13-18 probe sweeps to SIEM"})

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


def audit_icmpv4_timestamp_addrmask_rfc950(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_icmpv4_timestamp_addrmask_rfc950_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV132B",
        "title": "ICMPv4 Timestamp (13/14) & Address-Mask (17/18) (RFC 950 / RFC 6918) Recon-Drop Firewall Auditor",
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


@router.get("/network/icmpv4-timestamp-addrmask-rfc950-sec", response_class=HTMLResponse)
async def page_fwv132b(request: Request) -> HTMLResponse:
    res = audit_icmpv4_timestamp_addrmask_rfc950()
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


@router.get("/network/icmpv4-timestamp-addrmask-rfc950-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv132b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_icmpv4_timestamp_addrmask_rfc950()))


@router.post("/api/v1/network/icmpv4-timestamp-addrmask-rfc950-sec/audit")
async def api_audit_fwv132b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_icmpv4_timestamp_addrmask_rfc950(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

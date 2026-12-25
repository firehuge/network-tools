"""IP Fragmentation Fragility (RFC 8900) Tiny-Fragment & Overlapping-Offset IDS-Evasion Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_IP_FRAG_RFC8900_OVERLAP_TINY_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("overlapping_fragments_dropped", "Overlapping IPv4/IPv6 fragments dropped (RFC 5722 / RFC 8900)", "bool"),
    ("tiny_fragments_blocked", "Tiny fragments splitting L4 TCP/UDP headers (RFC 1858 / RFC 3128) dropped", "bool"),
    ("reassembly_buffer_bounded", "Max concurrent fragment reassembly chains per host (<= 64)", "int"),
    ("ipv6_atomic_frag_scrubbed", "IPv6 atomic/redundant fragments (RFC 6946 / RFC 8200) normalized or dropped", "bool"),
    ("frag_evasion_siem", "Blocked overlapping/tiny fragment evasion bursts alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_ip_frag_rfc8900_overlap_tiny_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-fw-01.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.191', 'zone': 'inet-edge', 'overlapping_fragments_dropped': True, 'tiny_fragments_blocked': True, 'reassembly_buffer_bounded': 32, 'ipv6_atomic_frag_scrubbed': True, 'frag_evasion_siem': True}, {'device': 'dmz-fw-02.example.org', 'vendor': 'pfSense', 'mgmt_ip': '198.51.100.192', 'zone': 'dmz-wan', 'overlapping_fragments_dropped': False, 'tiny_fragments_blocked': False, 'reassembly_buffer_bounded': 4096, 'ipv6_atomic_frag_scrubbed': False, 'frag_evasion_siem': False}, {'device': 'core-fw-03.example.net', 'vendor': 'FortiOS', 'mgmt_ip': '203.0.113.193', 'zone': 'ext-edge', 'overlapping_fragments_dropped': True, 'tiny_fragments_blocked': True, 'reassembly_buffer_bounded': 64, 'ipv6_atomic_frag_scrubbed': True, 'frag_evasion_siem': True}, {'device': 'branch-fw-04.example.com', 'vendor': 'Cisco FTD', 'mgmt_ip': '192.0.2.194', 'zone': 'branch-wan', 'overlapping_fragments_dropped': True, 'tiny_fragments_blocked': True, 'reassembly_buffer_bounded': 256, 'ipv6_atomic_frag_scrubbed': False, 'frag_evasion_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("overlapping_fragments_dropped")):
        passed += 1
    else:
        findings.append({"control": "overlapping_fragments_dropped", "issue": "Overlapping fragments cause OS-vs-IDS reassembly divergence and bypass perimeter signature inspection", "remediation": "Drop all overlapping IPv4 and IPv6 fragments unconditionally at perimeter firewalls"})
    if bool(rec.get("tiny_fragments_blocked")):
        passed += 1
    else:
        findings.append({"control": "tiny_fragments_blocked", "issue": "Tiny fragments split TCP flags across packets to evade stateless ACLs and L4 port filters", "remediation": "Block IPv4/IPv6 initial fragments too small to carry the complete L4 transport header"})
    if 1 <= rec.get("reassembly_buffer_bounded", 9999) <= 64:
        passed += 1
    else:
        findings.append({"control": "reassembly_buffer_bounded", "issue": "Unbounded fragment queues allow memory-exhaustion DoS via incomplete fragment floods", "remediation": "Cap fragment reassembly queues per source and enforce short (<= 15s) reassembly timeouts"})
    if bool(rec.get("ipv6_atomic_frag_scrubbed")):
        passed += 1
    else:
        findings.append({"control": "ipv6_atomic_frag_scrubbed", "issue": "Atomic IPv6 fragments bypass naive stateless inspection while remaining valid on end hosts", "remediation": "Process IPv6 atomic fragments in isolation or drop unnecessary non-MTU fragments at edge"})
    if bool(rec.get("frag_evasion_siem")):
        passed += 1
    else:
        findings.append({"control": "frag_evasion_siem", "issue": "Silent fragment drops hide active IDS/IPS evasion attempts against exposed services", "remediation": "Log and alert blocked overlapping, tiny, and out-of-bounds IP fragments to SIEM"})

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


def audit_ip_frag_rfc8900_overlap_tiny(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_ip_frag_rfc8900_overlap_tiny_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV133C",
        "title": "IP Fragmentation Fragility (RFC 8900) Tiny-Fragment & Overlapping-Offset IDS-Evasion Firewall Auditor",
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


@router.get("/network/ip-frag-rfc8900-overlap-tiny-sec", response_class=HTMLResponse)
async def page_fwv133c(request: Request) -> HTMLResponse:
    res = audit_ip_frag_rfc8900_overlap_tiny()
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


@router.get("/network/ip-frag-rfc8900-overlap-tiny-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv133c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_ip_frag_rfc8900_overlap_tiny()))


@router.post("/api/v1/network/ip-frag-rfc8900-overlap-tiny-sec/audit")
async def api_audit_fwv133c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_ip_frag_rfc8900_overlap_tiny(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

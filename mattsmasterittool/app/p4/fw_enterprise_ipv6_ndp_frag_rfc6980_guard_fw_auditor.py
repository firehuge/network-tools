"""IPv6 Neighbor Discovery Fragmentation (RFC 6980) ND-Inspection Evasion Drop Firewall Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_IPV6_NDP_FRAG_RFC6980_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("fragmented_ndp_dropped", "Fragmented IPv6 NDP (NS/NA/RS/RA/Redirect) silently dropped (RFC 6980)", "bool"),
    ("ndp_hop_limit_255_enforced", "IPv6 NDP Hop Limit == 255 strictly verified (RFC 4861)", "bool"),
    ("ndp_source_guard_enabled", "IPv6 ND Inspection / Source Guard binds link-local & GUA to switchport", "bool"),
    ("ndp_cache_exhaustion_capped", "Per-port IPv6 neighbor-cache binding cap (<= 16 entries)", "int"),
    ("ndp_frag_evasion_siem", "Blocked RFC 6980 fragmented NDP evasion attempts alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_ipv6_ndp_frag_rfc6980_records() -> list[dict[str, Any]]:
    return [{'device': 'core-sw-01.example.com', 'vendor': 'Cisco IOS-XE', 'mgmt_ip': '192.0.2.211', 'zone': 'corp-ipv6', 'fragmented_ndp_dropped': True, 'ndp_hop_limit_255_enforced': True, 'ndp_source_guard_enabled': True, 'ndp_cache_exhaustion_capped': 8, 'ndp_frag_evasion_siem': True}, {'device': 'acc-sw-02.example.org', 'vendor': 'Arista EOS', 'mgmt_ip': '198.51.100.212', 'zone': 'guest-ipv6', 'fragmented_ndp_dropped': False, 'ndp_hop_limit_255_enforced': False, 'ndp_source_guard_enabled': False, 'ndp_cache_exhaustion_capped': 1024, 'ndp_frag_evasion_siem': False}, {'device': 'edge-fw-03.example.net', 'vendor': 'PAN-OS', 'mgmt_ip': '203.0.113.213', 'zone': 'dmz-ipv6', 'fragmented_ndp_dropped': True, 'ndp_hop_limit_255_enforced': True, 'ndp_source_guard_enabled': True, 'ndp_cache_exhaustion_capped': 16, 'ndp_frag_evasion_siem': True}, {'device': 'branch-sw-04.example.com', 'vendor': 'Juniper Junos', 'mgmt_ip': '192.0.2.214', 'zone': 'branch-ipv6', 'fragmented_ndp_dropped': True, 'ndp_hop_limit_255_enforced': True, 'ndp_source_guard_enabled': False, 'ndp_cache_exhaustion_capped': 64, 'ndp_frag_evasion_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("fragmented_ndp_dropped")):
        passed += 1
    else:
        findings.append({"control": "fragmented_ndp_dropped", "issue": "Fragmented Neighbor Discovery packets evade stateless L2 ND-inspection and RA-Guard filters", "remediation": "Drop all IPv6 packets carrying both a Fragment Header and ICMPv6 NDP types 133-137"})
    if bool(rec.get("ndp_hop_limit_255_enforced")):
        passed += 1
    else:
        findings.append({"control": "ndp_hop_limit_255_enforced", "issue": "Accepting NDP packets with Hop Limit < 255 allows off-link routed Neighbor Spoofing", "remediation": "Enforce strict Hop Limit == 255 validation on every inbound ICMPv6 NDP packet"})
    if bool(rec.get("ndp_source_guard_enabled")):
        passed += 1
    else:
        findings.append({"control": "ndp_source_guard_enabled", "issue": "Without ND inspection, rogue hosts hijack link-local neighbors and intercept IPv6 traffic", "remediation": "Enable IPv6 ND Inspection and IPv6 Source Guard across all user and server access VLANs"})
    if 1 <= rec.get("ndp_cache_exhaustion_capped", 9999) <= 16:
        passed += 1
    else:
        findings.append({"control": "ndp_cache_exhaustion_capped", "issue": "Unbounded IPv6 /64 neighbor scans exhaust router ND tables and drop legitimate hosts", "remediation": "Cap IPv6 neighbor-cache entries per access port (<= 16) and rate-limit unresolved NS gleaning"})
    if bool(rec.get("ndp_frag_evasion_siem")):
        passed += 1
    else:
        findings.append({"control": "ndp_frag_evasion_siem", "issue": "Silent NDP-fragment drops hide active L2 IPv6 MITM evasion tools on corporate VLANs", "remediation": "Log and alert blocked fragmented ICMPv6 NDP packets and ND-guard violations to SIEM"})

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


def audit_ipv6_ndp_frag_rfc6980(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_ipv6_ndp_frag_rfc6980_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV134A",
        "title": "IPv6 Neighbor Discovery Fragmentation (RFC 6980) ND-Inspection Evasion Drop Firewall Auditor",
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


@router.get("/network/ipv6-ndp-frag-rfc6980-sec", response_class=HTMLResponse)
async def page_fwv134a(request: Request) -> HTMLResponse:
    res = audit_ipv6_ndp_frag_rfc6980()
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


@router.get("/network/ipv6-ndp-frag-rfc6980-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv134a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_ipv6_ndp_frag_rfc6980()))


@router.post("/api/v1/network/ipv6-ndp-frag-rfc6980-sec/audit")
async def api_audit_fwv134a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_ipv6_ndp_frag_rfc6980(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

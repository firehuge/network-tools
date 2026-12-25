"""DNS Extended DNS Errors (EDE RFC 8914) & RPZ Diagnostic-Leak Perimeter Resolver Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_DNS_EDE_RFC8914_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("ede_extra_text_sanitized", "RFC 8914 EDE EXTRA-TEXT scrubbed of internal IPs/hostnames", "bool"),
    ("ede_code_15_17_logged", "EDE Blocked/Filtered (codes 15-17) logged to SIEM", "bool"),
    ("ede_dnssec_codes_6_12_enabled", "DNSSEC failure EDE codes (6-12) enabled internally", "bool"),
    ("ede_max_udp_payload_1232", "EDNS0 UDP payload capped at 1232B with EDE options", "bool"),
    ("external_ede_restricted", "Authoritative external listeners omit internal EDE codes", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_dns_ede_rfc8914_records() -> list[dict[str, Any]]:
    return [{'device': 'dns-rec-01.example.com', 'vendor': 'Unbound', 'mgmt_ip': '192.0.2.121', 'zone': 'corp-dns', 'ede_extra_text_sanitized': True, 'ede_code_15_17_logged': True, 'ede_dnssec_codes_6_12_enabled': True, 'ede_max_udp_payload_1232': True, 'external_ede_restricted': True}, {'device': 'dns-rec-02.example.org', 'vendor': 'BIND 9', 'mgmt_ip': '198.51.100.122', 'zone': 'guest-dns', 'ede_extra_text_sanitized': False, 'ede_code_15_17_logged': False, 'ede_dnssec_codes_6_12_enabled': False, 'ede_max_udp_payload_1232': False, 'external_ede_restricted': False}, {'device': 'dns-fw-03.example.net', 'vendor': 'Infoblox', 'mgmt_ip': '203.0.113.123', 'zone': 'dmz-resolver', 'ede_extra_text_sanitized': True, 'ede_code_15_17_logged': True, 'ede_dnssec_codes_6_12_enabled': True, 'ede_max_udp_payload_1232': True, 'external_ede_restricted': True}, {'device': 'dns-fw-04.example.com', 'vendor': 'PowerDNS', 'mgmt_ip': '192.0.2.124', 'zone': 'partner-dns', 'ede_extra_text_sanitized': False, 'ede_code_15_17_logged': True, 'ede_dnssec_codes_6_12_enabled': True, 'ede_max_udp_payload_1232': True, 'external_ede_restricted': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("ede_extra_text_sanitized")):
        passed += 1
    else:
        findings.append({"control": "ede_extra_text_sanitized", "issue": "Verbose EDE EXTRA-TEXT leaks internal forwarder IPs, RPZ feed names, and policy rules to external clients", "remediation": "Sanitize or suppress EDE EXTRA-TEXT strings on internet-facing and guest DNS resolvers"})
    if bool(rec.get("ede_code_15_17_logged")):
        passed += 1
    else:
        findings.append({"control": "ede_code_15_17_logged", "issue": "Unlogged EDE policy blocks blind SOC teams to compromised endpoints hitting sinkholed C2 domains", "remediation": "Stream RFC 8914 EDE codes 15 (Blocked), 16 (Censored), and 17 (Filtered) to SIEM"})
    if bool(rec.get("ede_dnssec_codes_6_12_enabled")):
        passed += 1
    else:
        findings.append({"control": "ede_dnssec_codes_6_12_enabled", "issue": "Disabling internal EDE DNSSEC diagnostics delays root-cause triage of bogus/expired zone signatures", "remediation": "Enable RFC 8914 EDE codes 6-12 on internal corporate recursive resolvers"})
    if bool(rec.get("ede_max_udp_payload_1232")):
        passed += 1
    else:
        findings.append({"control": "ede_max_udp_payload_1232", "issue": "Large EDE EXTRA-TEXT payloads push UDP responses past 1232B and trigger IP fragmentation attacks", "remediation": "Cap EDNS0 UDP buffer size to 1232 bytes (DNS Flag Day) when appending EDE options"})
    if bool(rec.get("external_ede_restricted")):
        passed += 1
    else:
        findings.append({"control": "external_ede_restricted", "issue": "Exposing internal EDE codes on authoritative edge servers aids external resolver fingerprinting", "remediation": "Restrict verbose EDE reporting to authenticated internal views and strip on external authoritative views"})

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


def audit_dns_ede_rfc8914(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_dns_ede_rfc8914_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV125D",
        "title": "DNS Extended DNS Errors (EDE RFC 8914) & RPZ Diagnostic-Leak Perimeter Resolver Auditor",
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


@router.get("/network/dns-ede-rfc8914-sec", response_class=HTMLResponse)
async def page_fwv125d(request: Request) -> HTMLResponse:
    res = audit_dns_ede_rfc8914()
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


@router.get("/network/dns-ede-rfc8914-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv125d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_dns_ede_rfc8914()))


@router.post("/api/v1/network/dns-ede-rfc8914-sec/audit")
async def api_audit_fwv125d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_dns_ede_rfc8914(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

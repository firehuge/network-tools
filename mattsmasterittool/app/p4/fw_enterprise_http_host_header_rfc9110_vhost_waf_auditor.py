"""HTTP Host Header Injection (RFC 9110) Password-Reset Poisoning & Virtual-Host WAF Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP_HOST_HEADER_RFC9110_VHOST_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("host_header_allowlisted", "Incoming HTTP Host header validated against explicit virtual-host allowlist", "bool"),
    ("duplicate_host_rejected_400", "Duplicate Host headers & mismatched absolute-URI authority rejected with 400 (RFC 9110)", "bool"),
    ("x_forwarded_host_stripped", "Untrusted X-Forwarded-Host and X-Host override headers stripped at edge", "bool"),
    ("tls_sni_host_aligned", "TLS SNI matches HTTP Host header (returns 421 Misdirected Request on mismatch)", "bool"),
    ("host_injection_siem", "Blocked Host-header injection & SNI/Host mismatch probes alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http_host_header_rfc9110_vhost_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-waf-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.81', 'zone': 'public-web', 'host_header_allowlisted': True, 'duplicate_host_rejected_400': True, 'x_forwarded_host_stripped': True, 'tls_sni_host_aligned': True, 'host_injection_siem': True}, {'device': 'vhost-proxy-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.82', 'zone': 'dmz-web', 'host_header_allowlisted': False, 'duplicate_host_rejected_400': False, 'x_forwarded_host_stripped': False, 'tls_sni_host_aligned': False, 'host_injection_siem': False}, {'device': 'adc-gw-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.83', 'zone': 'portal-edge', 'host_header_allowlisted': True, 'duplicate_host_rejected_400': True, 'x_forwarded_host_stripped': True, 'tls_sni_host_aligned': True, 'host_injection_siem': True}, {'device': 'haproxy-04.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.84', 'zone': 'partner-web', 'host_header_allowlisted': True, 'duplicate_host_rejected_400': True, 'x_forwarded_host_stripped': False, 'tls_sni_host_aligned': False, 'host_injection_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("host_header_allowlisted")):
        passed += 1
    else:
        findings.append({"control": "host_header_allowlisted", "issue": "Unvalidated Host headers enable password-reset link poisoning, SSRF routing, and web cache poisoning", "remediation": "Reject any request whose Host header is not in the explicit per-VIP FQDN allowlist"})
    if bool(rec.get("duplicate_host_rejected_400")):
        passed += 1
    else:
        findings.append({"control": "duplicate_host_rejected_400", "issue": "Ambiguous duplicate Host headers cause proxy-vs-origin routing desync and ACL bypass", "remediation": "Reject requests containing multiple Host headers or mismatched request-target authorities with HTTP 400"})
    if bool(rec.get("x_forwarded_host_stripped")):
        passed += 1
    else:
        findings.append({"control": "x_forwarded_host_stripped", "issue": "Forwarding client-supplied X-Forwarded-Host lets attackers poison generated password-reset URLs", "remediation": "Strip X-Forwarded-Host, X-Host, and X-Original-URL on all untrusted external ingress"})
    if bool(rec.get("tls_sni_host_aligned")):
        passed += 1
    else:
        findings.append({"control": "tls_sni_host_aligned", "issue": "SNI-vs-Host mismatch lets attackers reach internal vhosts over a public TLS certificate", "remediation": "Enforce SNI-to-Host alignment at the TLS terminator and return HTTP 421 on mismatch"})
    if bool(rec.get("host_injection_siem")):
        passed += 1
    else:
        findings.append({"control": "host_injection_siem", "issue": "Silent 400/421 drops hide active password-reset poisoning and internal vhost enumeration", "remediation": "Log and alert rejected Host-header, X-Forwarded-Host, and SNI mismatch probes to SIEM"})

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


def audit_http_host_header_rfc9110_vhost(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http_host_header_rfc9110_vhost_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV136D",
        "title": "HTTP Host Header Injection (RFC 9110) Password-Reset Poisoning & Virtual-Host WAF Auditor",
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


@router.get("/network/http-host-header-rfc9110-vhost-sec", response_class=HTMLResponse)
async def page_fwv136d(request: Request) -> HTMLResponse:
    res = audit_http_host_header_rfc9110_vhost()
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


@router.get("/network/http-host-header-rfc9110-vhost-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv136d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http_host_header_rfc9110_vhost()))


@router.post("/api/v1/network/http-host-header-rfc9110-vhost-sec/audit")
async def api_audit_fwv136d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http_host_header_rfc9110_vhost(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

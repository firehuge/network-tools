"""TLS OCSP Must-Staple (RFC 7633 / RFC 6066) Revocation-Bypass & Soft-Fail Perimeter Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_TLS_OCSP_MUST_STAPLE_RFC7633_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("ocsp_stapling_enabled", "TLS OCSP Stapling (RFC 6066) enabled on external VIPs", "bool"),
    ("ocsp_response_prefetched", "OCSP responses prefetched and refreshed before nextUpdate", "bool"),
    ("must_staple_honored", "RFC 7633 TLS Feature (status_request) Must-Staple honored", "bool"),
    ("ocsp_responder_egress_scoped", "ADC OCSP responder egress allowlisted and monitored", "bool"),
    ("stale_staple_alerted_siem", "Stale or revoked OCSP staple events alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_tls_ocsp_must_staple_rfc7633_records() -> list[dict[str, Any]]:
    return [{'device': 'adc-edge-01.example.com', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '192.0.2.91', 'zone': 'public-web', 'ocsp_stapling_enabled': True, 'ocsp_response_prefetched': True, 'must_staple_honored': True, 'ocsp_responder_egress_scoped': True, 'stale_staple_alerted_siem': True}, {'device': 'revproxy-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.92', 'zone': 'dmz-web', 'ocsp_stapling_enabled': False, 'ocsp_response_prefetched': False, 'must_staple_honored': False, 'ocsp_responder_egress_scoped': False, 'stale_staple_alerted_siem': False}, {'device': 'envoy-gw-03.example.net', 'vendor': 'Envoy', 'mgmt_ip': '203.0.113.93', 'zone': 'api-edge', 'ocsp_stapling_enabled': True, 'ocsp_response_prefetched': True, 'must_staple_honored': True, 'ocsp_responder_egress_scoped': True, 'stale_staple_alerted_siem': True}, {'device': 'lb-edge-04.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.94', 'zone': 'partner-web', 'ocsp_stapling_enabled': True, 'ocsp_response_prefetched': False, 'must_staple_honored': True, 'ocsp_responder_egress_scoped': False, 'stale_staple_alerted_siem': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("ocsp_stapling_enabled")):
        passed += 1
    else:
        findings.append({"control": "ocsp_stapling_enabled", "issue": "Without OCSP stapling, clients must query third-party responders or soft-fail on blocked OCSP", "remediation": "Enable TLS OCSP stapling on all public HTTPS VIPs, ADCs, and reverse proxies"})
    if bool(rec.get("ocsp_response_prefetched")):
        passed += 1
    else:
        findings.append({"control": "ocsp_response_prefetched", "issue": "On-demand OCSP fetching causes first-connection stalls and unstapled handshakes during responder outages", "remediation": "Configure background OCSP prefetching with refresh at <= 50% of response validity"})
    if bool(rec.get("must_staple_honored")):
        passed += 1
    else:
        findings.append({"control": "must_staple_honored", "issue": "Serving a Must-Staple leaf certificate without a valid stapled OCSP response breaks strict clients", "remediation": "Ensure every RFC 7633 Must-Staple certificate has redundant OCSP cache refresh and alerting"})
    if bool(rec.get("ocsp_responder_egress_scoped")):
        passed += 1
    else:
        findings.append({"control": "ocsp_responder_egress_scoped", "issue": "Unrestricted or broken OCSP egress leads to silent stale staples or SSRF exposure", "remediation": "Allowlist CA OCSP responder FQDNs/ports on ADC egress firewalls and monitor HTTP 200 health"})
    if bool(rec.get("stale_staple_alerted_siem")):
        passed += 1
    else:
        findings.append({"control": "stale_staple_alerted_siem", "issue": "Silent OCSP cache expiration lets revoked certificates continue serving undetected", "remediation": "Alert SIEM immediately whenever an OCSP staple ages past 75% of nextUpdate or returns Revoked"})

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


def audit_tls_ocsp_must_staple_rfc7633(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_tls_ocsp_must_staple_rfc7633_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV131A",
        "title": "TLS OCSP Must-Staple (RFC 7633 / RFC 6066) Revocation-Bypass & Soft-Fail Perimeter Auditor",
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


@router.get("/network/tls-ocsp-must-staple-rfc7633-sec", response_class=HTMLResponse)
async def page_fwv131a(request: Request) -> HTMLResponse:
    res = audit_tls_ocsp_must_staple_rfc7633()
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


@router.get("/network/tls-ocsp-must-staple-rfc7633-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv131a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_tls_ocsp_must_staple_rfc7633()))


@router.post("/api/v1/network/tls-ocsp-must-staple-rfc7633-sec/audit")
async def api_audit_fwv131a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_tls_ocsp_must_staple_rfc7633(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

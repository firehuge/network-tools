"""HTTP Expect: 100-continue (RFC 9110) Request-Smuggling & Slow-POST WAF Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP_EXPECT_100_RFC9110_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("unknown_expect_417_rejected", "Non-100-continue Expect header tokens rejected with HTTP 417", "bool"),
    ("expect_100_timeout_capped", "100-continue body-wait timeout (seconds)", "int"),
    ("early_body_desync_guarded", "Early request-body arrival before 100-continue safely framed", "bool"),
    ("waf_inspects_after_100", "WAF inspects full POST body after 100-continue approval", "bool"),
    ("expect_abuse_logged_siem", "Repeated 417 / 100-continue timeout abuse alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http_expect_100_rfc9110_records() -> list[dict[str, Any]]:
    return [{'device': 'waf-edge-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.71', 'zone': 'public-api', 'unknown_expect_417_rejected': True, 'expect_100_timeout_capped': 3, 'early_body_desync_guarded': True, 'waf_inspects_after_100': True, 'expect_abuse_logged_siem': True}, {'device': 'revproxy-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.72', 'zone': 'dmz-web', 'unknown_expect_417_rejected': False, 'expect_100_timeout_capped': 60, 'early_body_desync_guarded': False, 'waf_inspects_after_100': False, 'expect_abuse_logged_siem': False}, {'device': 'adc-gw-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.73', 'zone': 'partner-api', 'unknown_expect_417_rejected': True, 'expect_100_timeout_capped': 5, 'early_body_desync_guarded': True, 'waf_inspects_after_100': True, 'expect_abuse_logged_siem': True}, {'device': 'lb-edge-04.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.74', 'zone': 'app-dmz', 'unknown_expect_417_rejected': True, 'expect_100_timeout_capped': 15, 'early_body_desync_guarded': False, 'waf_inspects_after_100': True, 'expect_abuse_logged_siem': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("unknown_expect_417_rejected")):
        passed += 1
    else:
        findings.append({"control": "unknown_expect_417_rejected", "issue": "Forwarding malformed or obfuscated Expect headers triggers proxy/origin parser desync", "remediation": "Reject any Expect header value other than 100-continue with HTTP 417 Expectation Failed"})
    if 1 <= rec.get("expect_100_timeout_capped", 999) <= 5:
        passed += 1
    else:
        findings.append({"control": "expect_100_timeout_capped", "issue": "Long Expect: 100-continue stalls hold backend worker threads open in Slow-POST exhaustion attacks", "remediation": "Cap Expect: 100-continue wait timeout to <= 5 seconds at edge proxies"})
    if bool(rec.get("early_body_desync_guarded")):
        passed += 1
    else:
        findings.append({"control": "early_body_desync_guarded", "issue": "Clients sending body bytes before receiving 100 Continue can smuggle follow-on requests across keep-alive pools", "remediation": "Normalize Content-Length/TE framing and close upstream keep-alive on 4xx/early-body mismatches"})
    if bool(rec.get("waf_inspects_after_100")):
        passed += 1
    else:
        findings.append({"control": "waf_inspects_after_100", "issue": "Bypassing WAF body inspection on 100-continue handshakes lets SQLi/RCE payloads reach origins", "remediation": "Enforce full WAF body inspection on requests negotiated via Expect: 100-continue"})
    if bool(rec.get("expect_abuse_logged_siem")):
        passed += 1
    else:
        findings.append({"control": "expect_abuse_logged_siem", "issue": "Silent 417/408 spikes conceal active request-smuggling fuzzers", "remediation": "Log and alert repeated HTTP 417 and 100-continue timeout anomalies to SIEM"})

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


def audit_http_expect_100_rfc9110(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http_expect_100_rfc9110_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV130C",
        "title": "HTTP Expect: 100-continue (RFC 9110) Request-Smuggling & Slow-POST WAF Auditor",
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


@router.get("/network/http-expect-100-rfc9110-sec", response_class=HTMLResponse)
async def page_fwv130c(request: Request) -> HTMLResponse:
    res = audit_http_expect_100_rfc9110()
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


@router.get("/network/http-expect-100-rfc9110-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv130c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http_expect_100_rfc9110()))


@router.post("/api/v1/network/http-expect-100-rfc9110-sec/audit")
async def api_audit_fwv130c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http_expect_100_rfc9110(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

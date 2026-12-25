"""HTTP/2 CONTINUATION Flood (CVE-2024-27316 / RFC 9113) & Frame-Rate Perimeter Proxy Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP2_CONTINUATION_RFC9113_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("max_continuation_frames", "Max CONTINUATION frames per header block", "int"),
    ("header_list_size_kb", "Max HTTP/2 header list size (KB)", "int"),
    ("settings_ping_rate_limit", "SETTINGS/PING/RST_STREAM frame rate limit enabled", "bool"),
    ("end_headers_timeout_sec", "END_HEADERS completion timeout (seconds)", "int"),
    ("patched_h2_engine", "HTTP/2 stack patched for CVE-2024-27316", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http2_continuation_rfc9113_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-waf-01.example.com', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '192.0.2.41', 'zone': 'dmz-ingress', 'max_continuation_frames': 4, 'header_list_size_kb': 32, 'settings_ping_rate_limit': True, 'end_headers_timeout_sec': 5, 'patched_h2_engine': True}, {'device': 'revproxy-02.example.org', 'vendor': 'Envoy', 'mgmt_ip': '198.51.100.42', 'zone': 'public-api', 'max_continuation_frames': 64, 'header_list_size_kb': 256, 'settings_ping_rate_limit': False, 'end_headers_timeout_sec': 60, 'patched_h2_engine': False}, {'device': 'adc-gw-03.example.net', 'vendor': 'HAProxy', 'mgmt_ip': '203.0.113.43', 'zone': 'partner-edge', 'max_continuation_frames': 8, 'header_list_size_kb': 64, 'settings_ping_rate_limit': True, 'end_headers_timeout_sec': 10, 'patched_h2_engine': True}, {'device': 'ingress-fw-04.example.com', 'vendor': 'PAN-OS', 'mgmt_ip': '192.0.2.44', 'zone': 'untrust-web', 'max_continuation_frames': 32, 'header_list_size_kb': 128, 'settings_ping_rate_limit': True, 'end_headers_timeout_sec': 30, 'patched_h2_engine': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if rec.get("max_continuation_frames", 999) <= 8:
        passed += 1
    else:
        findings.append({"control": "max_continuation_frames", "issue": "Unbounded HTTP/2 CONTINUATION frames allow CVE-2024-27316 CPU/memory exhaustion", "remediation": "Enforce max_continuation_frames <= 8 (RFC 9113 / CVE-2024-27316) and drop streams exceeding header-list budget"})
    if rec.get("header_list_size_kb", 999) <= 64:
        passed += 1
    else:
        findings.append({"control": "header_list_size_kb", "issue": "Oversized HTTP/2 header list permits HPACK/CONTINUATION memory amplification", "remediation": "Cap SETTINGS_MAX_HEADER_LIST_SIZE to <= 64 KB on edge reverse proxies and WAFs"})
    if bool(rec.get("settings_ping_rate_limit")):
        passed += 1
    else:
        findings.append({"control": "settings_ping_rate_limit", "issue": "Missing HTTP/2 control-frame rate limiting exposes edge proxies to rapid-reset and ping floods", "remediation": "Enable HTTP/2 control-frame rate limits (SETTINGS, PING, RST_STREAM) with GOAWAY ENHANCE_YOUR_CALM"})
    if 1 <= rec.get("end_headers_timeout_sec", 999) <= 10:
        passed += 1
    else:
        findings.append({"control": "end_headers_timeout_sec", "issue": "Slow or missing END_HEADERS timeout lets attackers hold open header-block parsers indefinitely", "remediation": "Set END_HEADERS timeout <= 10s so incomplete CONTINUATION chains close promptly"})
    if bool(rec.get("patched_h2_engine")):
        passed += 1
    else:
        findings.append({"control": "patched_h2_engine", "issue": "Unpatched HTTP/2 proxy engine vulnerable to CONTINUATION frame flood DoS", "remediation": "Upgrade NGINX/Envoy/HAProxy/F5/WAF HTTP/2 engine to CVE-2024-27316 remediated build"})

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


def audit_http2_continuation_rfc9113(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http2_continuation_rfc9113_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV124A",
        "title": "HTTP/2 CONTINUATION Flood (CVE-2024-27316 / RFC 9113) & Frame-Rate Perimeter Proxy Auditor",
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


@router.get("/network/http2-continuation-rfc9113-sec", response_class=HTMLResponse)
async def page_fwv124a(request: Request) -> HTMLResponse:
    res = audit_http2_continuation_rfc9113()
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


@router.get("/network/http2-continuation-rfc9113-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv124a(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http2_continuation_rfc9113()))


@router.post("/api/v1/network/http2-continuation-rfc9113-sec/audit")
async def api_audit_fwv124a(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http2_continuation_rfc9113(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

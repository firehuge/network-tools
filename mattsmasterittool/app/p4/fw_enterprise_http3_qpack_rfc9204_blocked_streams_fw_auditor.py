"""HTTP/3 QPACK (RFC 9204) Dynamic-Table Memory Exhaustion & Blocked Streams Perimeter Proxy Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP3_QPACK_RFC9204_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("qpack_max_table_kb", "QPACK dynamic table capacity cap (KB)", "int"),
    ("qpack_blocked_streams_max", "Max QPACK blocked streams per connection", "int"),
    ("encoder_stream_rate_limit", "QPACK encoder/decoder stream rate limit enabled", "bool"),
    ("max_field_section_kb", "HTTP/3 MAX_FIELD_SECTION_SIZE cap (KB)", "int"),
    ("blocked_stream_timeout_sec", "Blocked QPACK stream eviction timeout (seconds)", "int"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http3_qpack_rfc9204_records() -> list[dict[str, Any]]:
    return [{'device': 'h3-waf-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.91', 'zone': 'api-edge', 'qpack_max_table_kb': 4, 'qpack_blocked_streams_max': 8, 'encoder_stream_rate_limit': True, 'max_field_section_kb': 32, 'blocked_stream_timeout_sec': 5}, {'device': 'h3-waf-02.example.org', 'vendor': 'HAProxy', 'mgmt_ip': '198.51.100.92', 'zone': 'public-web', 'qpack_max_table_kb': 256, 'qpack_blocked_streams_max': 200, 'encoder_stream_rate_limit': False, 'max_field_section_kb': 512, 'blocked_stream_timeout_sec': 90}, {'device': 'h3-lb-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.93', 'zone': 'dmz-ingress', 'qpack_max_table_kb': 16, 'qpack_blocked_streams_max': 16, 'encoder_stream_rate_limit': True, 'max_field_section_kb': 64, 'blocked_stream_timeout_sec': 10}, {'device': 'h3-gw-04.example.com', 'vendor': 'NGINX', 'mgmt_ip': '192.0.2.94', 'zone': 'partner-api', 'qpack_max_table_kb': 64, 'qpack_blocked_streams_max': 50, 'encoder_stream_rate_limit': True, 'max_field_section_kb': 128, 'blocked_stream_timeout_sec': 30}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if rec.get("qpack_max_table_kb", 9999) <= 16:
        passed += 1
    else:
        findings.append({"control": "qpack_max_table_kb", "issue": "Oversized QPACK dynamic tables allow per-connection memory exhaustion across HTTP/3 workers", "remediation": "Cap SETTINGS_QPACK_MAX_TABLE_CAPACITY to <= 16 KB on public HTTP/3 proxies"})
    if rec.get("qpack_blocked_streams_max", 9999) <= 16:
        passed += 1
    else:
        findings.append({"control": "qpack_blocked_streams_max", "issue": "Unbounded QPACK blocked streams let attackers stall HTTP/3 request parsers indefinitely", "remediation": "Limit SETTINGS_QPACK_BLOCKED_STREAMS to <= 16 concurrent blocked streams"})
    if bool(rec.get("encoder_stream_rate_limit")):
        passed += 1
    else:
        findings.append({"control": "encoder_stream_rate_limit", "issue": "Unthrottled QPACK encoder insertions enable CPU churn via continuous table eviction", "remediation": "Rate-limit QPACK encoder stream instructions and terminate abusive connections with QPACK_DECODER_STREAM_ERROR"})
    if 1 <= rec.get("max_field_section_kb", 9999) <= 64:
        passed += 1
    else:
        findings.append({"control": "max_field_section_kb", "issue": "Missing MAX_FIELD_SECTION_SIZE permits giant compressed header bombs over QUIC", "remediation": "Set SETTINGS_MAX_FIELD_SECTION_SIZE <= 64 KB on all HTTP/3 listeners"})
    if 1 <= rec.get("blocked_stream_timeout_sec", 9999) <= 10:
        passed += 1
    else:
        findings.append({"control": "blocked_stream_timeout_sec", "issue": "Missing timeout leaves QPACK-blocked streams pinned in memory until idle timeout", "remediation": "Enforce blocked-stream timeout <= 10s so stalled QPACK references fail fast"})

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


def audit_http3_qpack_rfc9204(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http3_qpack_rfc9204_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV125B",
        "title": "HTTP/3 QPACK (RFC 9204) Dynamic-Table Memory Exhaustion & Blocked Streams Perimeter Proxy Auditor",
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


@router.get("/network/http3-qpack-rfc9204-sec", response_class=HTMLResponse)
async def page_fwv125b(request: Request) -> HTMLResponse:
    res = audit_http3_qpack_rfc9204()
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


@router.get("/network/http3-qpack-rfc9204-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv125b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http3_qpack_rfc9204()))


@router.post("/api/v1/network/http3-qpack-rfc9204-sec/audit")
async def api_audit_fwv125b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http3_qpack_rfc9204(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

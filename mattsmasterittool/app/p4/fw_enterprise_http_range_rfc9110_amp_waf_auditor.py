"""HTTP Range Header (RFC 9110) Byte-Range Amplification & Cache-Poisoning WAF Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP_RANGE_RFC9110_AMP_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("max_byte_ranges_capped", "Maximum byte-range specifiers per Range header", "int"),
    ("overlapping_ranges_blocked", "Overlapping or reverse byte-range specifiers rejected", "bool"),
    ("range_206_cache_isolated", "206 Partial Content responses safely keyed in edge cache", "bool"),
    ("if_range_validator_enforced", "Strict ETag/Last-Modified validation on If-Range", "bool"),
    ("range_abuse_logged_siem", "Excessive Range / 416 abuse alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http_range_rfc9110_amp_records() -> list[dict[str, Any]]:
    return [{'device': 'waf-edge-01.example.com', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '192.0.2.31', 'zone': 'public-web', 'max_byte_ranges_capped': 5, 'overlapping_ranges_blocked': True, 'range_206_cache_isolated': True, 'if_range_validator_enforced': True, 'range_abuse_logged_siem': True}, {'device': 'proxy-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.32', 'zone': 'cdn-origin', 'max_byte_ranges_capped': 200, 'overlapping_ranges_blocked': False, 'range_206_cache_isolated': False, 'if_range_validator_enforced': False, 'range_abuse_logged_siem': False}, {'device': 'envoy-gw-03.example.net', 'vendor': 'Envoy', 'mgmt_ip': '203.0.113.33', 'zone': 'api-dmz', 'max_byte_ranges_capped': 3, 'overlapping_ranges_blocked': True, 'range_206_cache_isolated': True, 'if_range_validator_enforced': True, 'range_abuse_logged_siem': True}, {'device': 'lb-edge-04.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.34', 'zone': 'media-dmz', 'max_byte_ranges_capped': 12, 'overlapping_ranges_blocked': True, 'range_206_cache_isolated': False, 'if_range_validator_enforced': True, 'range_abuse_logged_siem': False}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if 1 <= rec.get("max_byte_ranges_capped", 999) <= 5:
        passed += 1
    else:
        findings.append({"control": "max_byte_ranges_capped", "issue": "Unbounded multi-range requests trigger massive multipart/byteranges RAM and bandwidth amplification", "remediation": "Cap Range header specifiers to <= 5 per request at edge WAFs and reverse proxies"})
    if bool(rec.get("overlapping_ranges_blocked")):
        passed += 1
    else:
        findings.append({"control": "overlapping_ranges_blocked", "issue": "Overlapping byte ranges amplify origin disk I/O and proxy buffer allocation", "remediation": "Block or coalesce overlapping/non-monotonic byte-range requests with HTTP 416"})
    if bool(rec.get("range_206_cache_isolated")):
        passed += 1
    else:
        findings.append({"control": "range_206_cache_isolated", "issue": "Improperly caching 206 fragments poisons full-object 200 responses for subsequent clients", "remediation": "Normalize edge cache keys or fetch full objects from origin before slicing 206 responses"})
    if bool(rec.get("if_range_validator_enforced")):
        passed += 1
    else:
        findings.append({"control": "if_range_validator_enforced", "issue": "Weak If-Range handling stitches mismatched file revisions across range requests", "remediation": "Enforce strong ETag validation on If-Range headers before serving 206 responses"})
    if bool(rec.get("range_abuse_logged_siem")):
        passed += 1
    else:
        findings.append({"control": "range_abuse_logged_siem", "issue": "Silent 416 spikes conceal active HTTP byte-range DoS attempts", "remediation": "Log and rate-limit clients triggering repeated HTTP 416 or multi-range WAF blocks"})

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


def audit_http_range_rfc9110_amp(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http_range_rfc9110_amp_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV129C",
        "title": "HTTP Range Header (RFC 9110) Byte-Range Amplification & Cache-Poisoning WAF Auditor",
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


@router.get("/network/http-range-rfc9110-amp-sec", response_class=HTMLResponse)
async def page_fwv129c(request: Request) -> HTMLResponse:
    res = audit_http_range_rfc9110_amp()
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


@router.get("/network/http-range-rfc9110-amp-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv129c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http_range_rfc9110_amp()))


@router.post("/api/v1/network/http-range-rfc9110-amp-sec/audit")
async def api_audit_fwv129c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http_range_rfc9110_amp(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""HTTP Web Cache Deception & Shared-Cache Vary (RFC 9111) WAF / CDN Edge Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP_CACHE_DECEPTION_RFC9111_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("cache_by_content_type_not_ext", "Edge cache keys on origin Cache-Control/Content-Type, not URL extension", "bool"),
    ("auth_responses_no_store", "Authenticated responses enforce Cache-Control: private, no-store", "bool"),
    ("path_delimiter_normalized", "Path delimiters (;, %2f, %3b, %23) normalized consistently with origin", "bool"),
    ("vary_header_safe_keying", "RFC 9111 Vary header excludes unkeyed spoofable headers", "bool"),
    ("cache_deception_probe_siem", "Web Cache Deception & unkeyed-header poison probes alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http_cache_deception_rfc9111_records() -> list[dict[str, Any]]:
    return [{'device': 'cdn-waf-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.161', 'zone': 'public-web', 'cache_by_content_type_not_ext': True, 'auth_responses_no_store': True, 'path_delimiter_normalized': True, 'vary_header_safe_keying': True, 'cache_deception_probe_siem': True}, {'device': 'edge-cache-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.162', 'zone': 'cdn-dmz', 'cache_by_content_type_not_ext': False, 'auth_responses_no_store': False, 'path_delimiter_normalized': False, 'vary_header_safe_keying': False, 'cache_deception_probe_siem': False}, {'device': 'adc-gw-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.163', 'zone': 'portal-edge', 'cache_by_content_type_not_ext': True, 'auth_responses_no_store': True, 'path_delimiter_normalized': True, 'vary_header_safe_keying': True, 'cache_deception_probe_siem': True}, {'device': 'varnish-04.example.com', 'vendor': 'Varnish', 'mgmt_ip': '192.0.2.164', 'zone': 'app-cache', 'cache_by_content_type_not_ext': True, 'auth_responses_no_store': True, 'path_delimiter_normalized': False, 'vary_header_safe_keying': False, 'cache_deception_probe_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("cache_by_content_type_not_ext")):
        passed += 1
    else:
        findings.append({"control": "cache_by_content_type_not_ext", "issue": "Caching dynamic authenticated pages solely because the URL ends in .css/.js enables Web Cache Deception", "remediation": "Never override origin Cache-Control based on URL file extensions; respect Content-Type and Cache-Control"})
    if bool(rec.get("auth_responses_no_store")):
        passed += 1
    else:
        findings.append({"control": "auth_responses_no_store", "issue": "Missing private/no-store on authenticated endpoints leaks session tokens and PII from shared CDN caches", "remediation": "Enforce Cache-Control: private, no-store on all authenticated API and account endpoints"})
    if bool(rec.get("path_delimiter_normalized")):
        passed += 1
    else:
        findings.append({"control": "path_delimiter_normalized", "issue": "Delimiter discrepancies between CDN and origin allow /account;x.css to cache sensitive user pages", "remediation": "Normalize URL path delimiters and reject ambiguous encoded semicolons/slashes at edge WAFs"})
    if bool(rec.get("vary_header_safe_keying")):
        passed += 1
    else:
        findings.append({"control": "vary_header_safe_keying", "issue": "Unkeyed Host/X-Forwarded-Host headers in cached responses enable Web Cache Poisoning", "remediation": "Strip untrusted proxy headers and align CDN cache keys with RFC 9111 Vary directives"})
    if bool(rec.get("cache_deception_probe_siem")):
        passed += 1
    else:
        findings.append({"control": "cache_deception_probe_siem", "issue": "Silent CDN cache hits on dynamic paths with static suffixes conceal account-takeover scraping", "remediation": "Alert SIEM on authenticated requests targeting unexpected static-extension path suffixes"})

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


def audit_http_cache_deception_rfc9111(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http_cache_deception_rfc9111_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV132D",
        "title": "HTTP Web Cache Deception & Shared-Cache Vary (RFC 9111) WAF / CDN Edge Auditor",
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


@router.get("/network/http-cache-deception-rfc9111-sec", response_class=HTMLResponse)
async def page_fwv132d(request: Request) -> HTMLResponse:
    res = audit_http_cache_deception_rfc9111()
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


@router.get("/network/http-cache-deception-rfc9111-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv132d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http_cache_deception_rfc9111()))


@router.post("/api/v1/network/http-cache-deception-rfc9111-sec/audit")
async def api_audit_fwv132d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http_cache_deception_rfc9111(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

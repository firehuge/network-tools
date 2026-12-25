"""HTTP CRLF Injection & Response Splitting (CWE-113) Edge WAF Auditor."""
from __future__ import annotations

import html
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

TITLE = 'HTTP CRLF Injection & Response Splitting (CWE-113) Edge WAF Auditor'
SLUG = 'http-crlf-splitting-cwe113-sec'
CHECKS = [('crlf_encoded_blocked', 'Block URL-encoded %0d%0a, double-encoded %250d%250a, and raw CR/LF in query and path', 25, 'CRITICAL'), ('unicode_linebreak_filtered', 'Block Unicode line-separator smuggling (U+0085, U+2028, U+2029) in HTTP inputs', 25, 'CRITICAL'), ('response_header_sanitized', 'Reject upstream responses containing embedded CR/LF in Location or Set-Cookie headers', 20, 'HIGH'), ('cookie_injection_prevented', 'Prevent injected Set-Cookie headers from poisoning shared CDN/reverse-proxy caches', 15, 'HIGH'), ('strict_rfc9110_header_parse', 'Enforce strict RFC 9110 header field-value token parsing at the edge proxy', 15, 'MEDIUM')]
DEMO_TARGETS = [{'target': 'edge-waf-crlf-01.example.com', 'ip': '192.0.2.231', 'zone': 'EXT-WAF', 'crlf_encoded_blocked': True, 'unicode_linebreak_filtered': True, 'response_header_sanitized': True, 'cookie_injection_prevented': True, 'strict_rfc9110_header_parse': True}, {'target': 'cdn-proxy-02.example.org', 'ip': '198.51.100.232', 'zone': 'EXT-CDN', 'crlf_encoded_blocked': True, 'unicode_linebreak_filtered': False, 'response_header_sanitized': True, 'cookie_injection_prevented': True, 'strict_rfc9110_header_parse': False}, {'target': 'legacy-lb-03.example.net', 'ip': '203.0.113.233', 'zone': 'DMZ-WEB', 'crlf_encoded_blocked': False, 'unicode_linebreak_filtered': False, 'response_header_sanitized': False, 'cookie_injection_prevented': False, 'strict_rfc9110_header_parse': False}]

COLS_HTTP_CRLF_SPLITTING_CWE113_SEC = [
    ("target", "Audited firewall, WAF, or gateway hostname", "text"),
    ("ip", "Management or VIP address (RFC 5737)", "text"),
    ("zone", "Security zone or VRF", "text"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("status", "Pass or Fail compliance verdict", "enum"),
    ("failed_controls", "Count of failed security controls", "int"),
    ("findings", "Detailed remediation findings", "list"),
]


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def evaluate_targets(targets: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = targets if isinstance(targets, list) and targets else DEMO_TARGETS
    rows: list[dict[str, Any]] = []
    for raw in items:
        score = 0
        findings: list[str] = []
        for key, desc, weight, sev in CHECKS:
            if bool(raw.get(key, False)):
                score += weight
            else:
                findings.append(f"[{sev}] {desc}")
        grade = _grade(score)
        rows.append(
            {
                "target": str(raw.get("target", "unknown.example.com")),
                "ip": str(raw.get("ip", "192.0.2.1")),
                "zone": str(raw.get("zone", "DMZ")),
                "score": score,
                "grade": grade,
                "status": "PASS" if score >= 80 else "FAIL",
                "failed_controls": len(findings),
                "findings": findings,
            }
        )
    avg_score = round(sum(r["score"] for r in rows) / max(len(rows), 1), 1)
    passing = sum(1 for r in rows if r["status"] == "PASS")
    return {
        "auditor": SLUG,
        "title": TITLE,
        "total_targets": len(rows),
        "passing_targets": passing,
        "failing_targets": len(rows) - passing,
        "average_score": avg_score,
        "rows": rows,
    }


@router.get(f"/network/{SLUG}", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    report = evaluate_targets()
    trs = []
    for r in report["rows"]:
        f_txt = "; ".join(r["findings"]) if r["findings"] else "All controls verified"
        trs.append(
            "<tr>"
            f"<td>{html.escape(r['target'])}</td>"
            f"<td>{html.escape(r['ip'])}</td>"
            f"<td>{html.escape(r['zone'])}</td>"
            f"<td>{r['score']}</td>"
            f"<td>{html.escape(r['grade'])}</td>"
            f"<td>{html.escape(r['status'])}</td>"
            f"<td>{html.escape(f_txt)}</td>"
            "</tr>"
        )
    body = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>{html.escape(TITLE)}</title></head><body>"
        f"<h1>{html.escape(TITLE)}</h1>"
        f"<p>Average Score: {report['average_score']} | Passing: {report['passing_targets']}/{report['total_targets']}</p>"
        f"<p><a href='/network/{SLUG}/report.md'>Download Markdown Report</a></p>"
        "<table><thead><tr>"
        "<th scope='col'>Target</th><th scope='col'>IP</th><th scope='col'>Zone</th>"
        "<th scope='col'>Score</th><th scope='col'>Grade</th><th scope='col'>Status</th>"
        "<th scope='col'>Findings</th>"
        "</tr></thead><tbody>"
        + "".join(trs)
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(content=body)


@router.get(f"/network/{SLUG}/report.md", response_class=PlainTextResponse)
async def md_report(request: Request) -> PlainTextResponse:
    report = evaluate_targets()
    lines = [
        f"# {TITLE}",
        "",
        f"- Total Targets: {report['total_targets']}",
        f"- Passing: {report['passing_targets']}",
        f"- Average Score: {report['average_score']}",
        "",
        "| Target | IP | Zone | Score | Grade | Status | Failed Controls |",
        "| --- | --- | --- | ---: | --- | --- | ---: |",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['target']} | {r['ip']} | {r['zone']} | {r['score']} | {r['grade']} | {r['status']} | {r['failed_controls']} |"
        )
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


@router.post(f"/api/v1/network/{SLUG}/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    orgs = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    targets = payload.get("targets") if isinstance(payload, dict) else None
    result = evaluate_targets(targets)
    result["allowed_orgs"] = orgs
    return JSONResponse(result)


def register(app, T=None):
    app.include_router(router)

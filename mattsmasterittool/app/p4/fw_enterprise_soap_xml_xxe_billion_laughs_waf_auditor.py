"""SOAP 1.1/1.2 XML XXE (CWE-611), Billion Laughs & WS-Security Edge WAF Auditor."""
from __future__ import annotations

import html
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

TITLE = 'SOAP 1.1/1.2 XML XXE (CWE-611), Billion Laughs & WS-Security Edge WAF Auditor'
SLUG = 'soap-xml-xxe-billion-laughs-sec'
CHECKS = [('soap_dtd_xxe_blocked', 'Reject DOCTYPE and external ENTITY declarations in SOAP 1.1/1.2 XML payloads', 25, 'CRITICAL'), ('billion_laughs_capped', 'Cap XML entity expansion ratio and element nesting depth to stop Billion Laughs DoS', 25, 'CRITICAL'), ('ws_security_sha256_enforced', 'Enforce WS-Security Timestamp and XMLDsig SHA-256+ on authenticated SOAP services', 20, 'HIGH'), ('xslt_xpath_injection_filtered', 'Block XSLT document()/script extensions and XPath injection in SOAP parameters', 15, 'HIGH'), ('wsdl_enumeration_restricted', 'Restrict public ?wsdl schema exposure and enforce strict XSD validation at gateway', 15, 'MEDIUM')]
DEMO_TARGETS = [{'target': 'xml-gw-prod-01.example.com', 'ip': '192.0.2.181', 'zone': 'EXT-API', 'soap_dtd_xxe_blocked': True, 'billion_laughs_capped': True, 'ws_security_sha256_enforced': True, 'xslt_xpath_injection_filtered': True, 'wsdl_enumeration_restricted': True}, {'target': 'erp-soap-waf-02.example.org', 'ip': '198.51.100.182', 'zone': 'PARTNER-DMZ', 'soap_dtd_xxe_blocked': True, 'billion_laughs_capped': False, 'ws_security_sha256_enforced': True, 'xslt_xpath_injection_filtered': True, 'wsdl_enumeration_restricted': False}, {'target': 'legacy-esb-gw-03.example.net', 'ip': '203.0.113.183', 'zone': 'DMZ-LEGACY', 'soap_dtd_xxe_blocked': False, 'billion_laughs_capped': False, 'ws_security_sha256_enforced': False, 'xslt_xpath_injection_filtered': False, 'wsdl_enumeration_restricted': False}]

COLS_SOAP_XML_XXE_BILLION_LAUGHS_SEC = [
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

"""Enterprise HTTP CSV / Spreadsheet Formula Injection (CWE-1236) & DDE Export Edge WAF Auditor.

Standard: CWE-1236 / OWASP CSV Injection / NIST SP 800-53 SI-10
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_CSV_FORMULA_CWE1236_SEC = [
    ('gateway_name', 'Edge WAF or DLP proxy hostname', 'text'),
    ('dde_formula_prefixes_blocked', 'True when DDE and external-fetch formula payloads are blocked on input', 'bool'),
    ('leading_trigger_chars_neutralized', 'True when leading =, +, -, @, tab, and CR cells are neutralized on CSV exports', 'bool'),
    ('csv_content_disposition_enforced', 'True when CSV exports enforce attachment disposition and nosniff', 'bool'),
    ('multipart_csv_upload_inspected', 'True when uploaded CSV/XLSX files are scanned for formula/DDE payloads', 'bool'),
    ('csv_injection_telemetry_logged', 'True when CWE-1236 formula-injection blocks are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('dde_formula_prefixes_blocked', 'Leading =cmd|, =HYPERLINK, =WEBSERVICE & DDE Payloads Blocked on Input', 25, 'Block form and JSON fields containing dangerous spreadsheet formula prefixes (=cmd|, =MSEXCEL|, =WEBSERVICE, =IMPORTXML) at the WAF.'),
    ('leading_trigger_chars_neutralized', 'Leading =, +, -, @, Tab & CR Trigger Characters Sanitized on CSV Exports', 25, 'Enforce response-side neutralization or single-quote prefixing for cells starting with =, +, -, @, 0x09, or 0x0D on CSV exports.'),
    ('csv_content_disposition_enforced', 'Export Routes Enforce Content-Disposition: attachment & text/csv nosniff', 25, 'Require Content-Disposition: attachment, text/csv media type, and X-Content-Type-Options: nosniff on all spreadsheet export routes.'),
    ('multipart_csv_upload_inspected', 'Inbound CSV/XLSX File Uploads Scanned for Macro & Formula Payloads', 15, 'Inspect multipart CSV/XLSX uploads at the WAF/ICAP layer for embedded DDE links and external-fetch formulas.'),
    ('csv_injection_telemetry_logged', 'Blocked CWE-1236 Formula-Injection Attempts Logged to SIEM', 10, 'Log blocked CWE-1236 CSV formula and DDE payloads with user session and route metadata to SOC SIEM.'),
]


def _grade(score: int) -> tuple[str, str]:
    if score >= 90:
        return "A", "low"
    if score >= 80:
        return "B", "low"
    if score >= 70:
        return "C", "medium"
    if score >= 60:
        return "D", "high"
    return "F", "critical"


def audit_target(item: dict) -> dict:
    score = 0
    findings = []
    res = {'gateway_name': str(item.get('gateway_name') or "unnamed-target.example.com")}
    for key, label, weight, remediation in CHECKS:
        passed = bool(item.get(key, False))
        res[key] = passed
        if passed:
            score += weight
        else:
            findings.append({"control": key, "label": label, "weight": weight, "remediation": remediation})
    grade, risk = _grade(score)
    res["score"] = score
    res["grade"] = grade
    res["risk_level"] = risk
    res["findings"] = findings
    return res


def run_audit(payload: dict) -> dict:
    raw_items = payload.get("items") or payload.get("targets")
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [{'gateway_name': 'waf-reports-edge-01.example.com', 'dde_formula_prefixes_blocked': True, 'leading_trigger_chars_neutralized': True, 'csv_content_disposition_enforced': True, 'multipart_csv_upload_inspected': True, 'csv_injection_telemetry_logged': True}, {'gateway_name': 'waf-legacy-export-02.example.net', 'dde_formula_prefixes_blocked': False, 'leading_trigger_chars_neutralized': False, 'csv_content_disposition_enforced': False, 'multipart_csv_upload_inspected': False, 'csv_injection_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV146C',
        "title": 'Enterprise HTTP CSV / Spreadsheet Formula Injection (CWE-1236) & DDE Export Edge WAF Auditor',
        "standard": 'CWE-1236 / OWASP CSV Injection / NIST SP 800-53 SI-10',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-csv-formula-cwe1236-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    if isinstance(tok, JSONResponse):
        return tok
    _ = apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(run_audit(payload))


@router.get("/network/http-csv-formula-cwe1236-sec/report.md")
async def md_report():
    report = run_audit({})
    lines = [
        f"# {report['title']}",
        "",
        f"- Standard: {report['standard']}",
        f"- Average Score: {report['average_score']}/100 (Grade {report['grade']}, Risk: {report['risk_level']})",
        "",
        "| Target | Score | Grade | Risk | Findings |",
        "| --- | ---: | :---: | :---: | ---: |",
    ]
    for item in report["items"]:
        lines.append(
            f"| {item['gateway_name']} | {item['score']} | {item['grade']} | {item['risk_level']} | {len(item['findings'])} |"
        )
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

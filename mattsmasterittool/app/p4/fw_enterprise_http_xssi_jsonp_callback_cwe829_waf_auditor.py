"""Enterprise HTTP Cross-Site Script Inclusion (XSSI) & JSONP Callback Hijacking (CWE-829) Edge WAF Auditor.

Standard: CWE-829 / OWASP ASVS V14.4 / Fetch Metadata / NIST SP 800-53 SC-18
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_XSSI_JSONP_CWE829_SEC = [
    ('gateway_name', 'Edge WAF or reverse proxy hostname', 'text'),
    ('nosniff_header_enforced', 'True when X-Content-Type-Options: nosniff is enforced on API responses', 'bool'),
    ('corp_same_origin_enforced', 'True when Cross-Origin-Resource-Policy: same-origin protects sensitive endpoints', 'bool'),
    ('jsonp_callbacks_disabled', 'True when legacy JSONP callback parameters are blocked on authenticated APIs', 'bool'),
    ('sec_fetch_dest_script_blocked', 'True when cross-site Sec-Fetch-Dest: script requests to APIs are rejected', 'bool'),
    ('xssi_probe_telemetry_logged', 'True when XSSI and JSONP probing attempts are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('nosniff_header_enforced', 'X-Content-Type-Options: nosniff Enforced on All API & Dynamic Responses', 25, 'Inject X-Content-Type-Options: nosniff on every API and authenticated response so browsers refuse MIME-sniffed script execution.'),
    ('corp_same_origin_enforced', 'Cross-Origin-Resource-Policy: same-origin Set on Sensitive JSON Endpoints', 25, 'Set Cross-Origin-Resource-Policy: same-origin on authenticated JSON and user-data routes to block cross-site <script> inclusion.'),
    ('jsonp_callbacks_disabled', 'Legacy JSONP Callback Query Parameters (?callback=/?jsonp=) Blocked', 25, 'Disable JSONP callback wrapping on authenticated APIs and reject arbitrary callback= function identifiers at the WAF.'),
    ('sec_fetch_dest_script_blocked', 'Cross-Site Sec-Fetch-Dest: script Requests to API Routes Rejected', 15, 'Drop requests to /api/* where Sec-Fetch-Dest is script and Sec-Fetch-Site is cross-site.'),
    ('xssi_probe_telemetry_logged', 'XSSI & JSONP Callback Probing Logged to SIEM', 10, 'Log blocked cross-site script-inclusion probes and rejected JSONP callback attempts to SOC SIEM.'),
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
        raw_items = [{'gateway_name': 'waf-edge-app-01.example.com', 'nosniff_header_enforced': True, 'corp_same_origin_enforced': True, 'jsonp_callbacks_disabled': True, 'sec_fetch_dest_script_blocked': True, 'xssi_probe_telemetry_logged': True}, {'gateway_name': 'waf-legacy-jsonp-02.example.net', 'nosniff_header_enforced': False, 'corp_same_origin_enforced': False, 'jsonp_callbacks_disabled': False, 'sec_fetch_dest_script_blocked': False, 'xssi_probe_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV145C',
        "title": 'Enterprise HTTP Cross-Site Script Inclusion (XSSI) & JSONP Callback Hijacking (CWE-829) Edge WAF Auditor',
        "standard": 'CWE-829 / OWASP ASVS V14.4 / Fetch Metadata / NIST SP 800-53 SC-18',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-xssi-jsonp-cwe829-sec/audit")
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


@router.get("/network/http-xssi-jsonp-cwe829-sec/report.md")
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

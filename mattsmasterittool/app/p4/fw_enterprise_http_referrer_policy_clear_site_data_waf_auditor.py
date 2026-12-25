"""Enterprise HTTP Referrer-Policy, URL-Token Leak & Clear-Site-Data Logout-Wipe Edge WAF Auditor.

Standard: W3C Referrer Policy / W3C Clear-Site-Data / OWASP ASVS V3.3 / NIST SP 800-53 SC-23
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_REFERRER_CLEAR_SITE_DATA_SEC = [
    ('gateway_name', 'Edge WAF or reverse proxy hostname', 'text'),
    ('strict_referrer_policy_enforced', 'True when strict Referrer-Policy is enforced on all responses', 'bool'),
    ('clear_site_data_on_logout', 'True when logout routes emit Clear-Site-Data wipe headers', 'bool'),
    ('query_string_tokens_blocked', 'True when session/API tokens in URL query strings are blocked', 'bool'),
    ('sensitive_cache_no_store', 'True when authenticated responses enforce Cache-Control: no-store', 'bool'),
    ('token_leak_telemetry_logged', 'True when URL-token leaks and header drift are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('strict_referrer_policy_enforced', 'Referrer-Policy: strict-origin-when-cross-origin (or no-referrer) Enforced', 25, 'Emit Referrer-Policy: strict-origin-when-cross-origin or no-referrer on all responses to stop path/query leakage to external domains.'),
    ('clear_site_data_on_logout', 'Logout Endpoints Emit Clear-Site-Data: "cache", "cookies", "storage"', 25, 'Send Clear-Site-Data: "cache", "cookies", "storage" on logout and session-revocation endpoints to purge shared-browser state.'),
    ('query_string_tokens_blocked', 'Session IDs, Reset Tokens & API Keys in URL Query Strings Rejected', 25, 'Block or alert on bearer tokens, session IDs, and API keys passed in URL query strings so they never leak into Referer headers or logs.'),
    ('sensitive_cache_no_store', 'Authenticated Responses Enforce Cache-Control: no-store, private', 15, 'Enforce Cache-Control: no-store, private and Pragma: no-cache on authenticated HTML and API responses.'),
    ('token_leak_telemetry_logged', 'Blocked URL-Token Leaks & Logout-Wipe Drift Logged to SOC SIEM', 10, 'Log URL-token exposure attempts and missing Referrer-Policy/Clear-Site-Data anomalies to SOC SIEM.'),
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
        raw_items = [{'gateway_name': 'waf-sso-edge-01.example.com', 'strict_referrer_policy_enforced': True, 'clear_site_data_on_logout': True, 'query_string_tokens_blocked': True, 'sensitive_cache_no_store': True, 'token_leak_telemetry_logged': True}, {'gateway_name': 'waf-legacy-auth-02.example.org', 'strict_referrer_policy_enforced': False, 'clear_site_data_on_logout': False, 'query_string_tokens_blocked': False, 'sensitive_cache_no_store': False, 'token_leak_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV148D',
        "title": 'Enterprise HTTP Referrer-Policy, URL-Token Leak & Clear-Site-Data Logout-Wipe Edge WAF Auditor',
        "standard": 'W3C Referrer Policy / W3C Clear-Site-Data / OWASP ASVS V3.3 / NIST SP 800-53 SC-23',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-referrer-clear-site-data-sec/audit")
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


@router.get("/network/http-referrer-clear-site-data-sec/report.md")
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

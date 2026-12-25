"""Enterprise HTTP Cookie Prefixes (__Host-/__Secure-) & Session-Fixation (CWE-384) Edge WAF Auditor.

Standard: RFC 6265bis / CWE-384 / OWASP ASVS V3.4 / NIST SP 800-53 SC-23
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_COOKIE_PREFIX_CWE384_SEC = [
    ('gateway_name', 'Edge WAF or reverse proxy hostname', 'text'),
    ('host_cookie_prefix_enforced', 'True when session cookies enforce the __Host- prefix', 'bool'),
    ('httponly_secure_samesite_enforced', 'True when auth cookies enforce HttpOnly, Secure, and SameSite', 'bool'),
    ('session_id_rotated_on_login', 'True when session IDs rotate on login to block CWE-384 fixation', 'bool'),
    ('duplicate_cookie_shadowing_blocked', 'True when duplicate conflicting session cookies are rejected', 'bool'),
    ('cookie_fixation_telemetry_logged', 'True when cookie-tossing and fixation anomalies are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('host_cookie_prefix_enforced', 'Session Cookies Use __Host- Prefix (Secure, Path=/, No Domain Attr)', 25, 'Prefix session cookies with __Host- (with Secure, Path=/, and omitted Domain) to prevent subdomain cookie-tossing attacks.'),
    ('httponly_secure_samesite_enforced', 'All Auth Cookies Enforce HttpOnly, Secure & SameSite=Lax/Strict', 25, 'Rewrite or validate Set-Cookie headers at the edge WAF to enforce HttpOnly, Secure, and SameSite=Lax or Strict.'),
    ('session_id_rotated_on_login', 'Pre-Auth Session ID Rotation Verified on Login/Privilege Elevation (CWE-384)', 25, 'Verify authentication responses issue a fresh session cookie upon login and privilege elevation to block CWE-384 session fixation.'),
    ('duplicate_cookie_shadowing_blocked', 'Duplicate Conflicting Cookie Names in Inbound Cookie Header Rejected', 15, 'Drop inbound requests carrying duplicate identically named session cookies (cookie-jar shadowing/tossing attempts).'),
    ('cookie_fixation_telemetry_logged', 'Cookie-Tossing & Session-Fixation Anomalies Logged to SOC SIEM', 10, 'Log duplicate-cookie shadowing blocks and insecure Set-Cookie drift alerts to SOC SIEM.'),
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
        raw_items = [{'gateway_name': 'waf-auth-edge-01.example.com', 'host_cookie_prefix_enforced': True, 'httponly_secure_samesite_enforced': True, 'session_id_rotated_on_login': True, 'duplicate_cookie_shadowing_blocked': True, 'cookie_fixation_telemetry_logged': True}, {'gateway_name': 'waf-legacy-sso-02.example.net', 'host_cookie_prefix_enforced': False, 'httponly_secure_samesite_enforced': False, 'session_id_rotated_on_login': False, 'duplicate_cookie_shadowing_blocked': False, 'cookie_fixation_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV149C',
        "title": 'Enterprise HTTP Cookie Prefixes (__Host-/__Secure-) & Session-Fixation (CWE-384) Edge WAF Auditor',
        "standard": 'RFC 6265bis / CWE-384 / OWASP ASVS V3.4 / NIST SP 800-53 SC-23',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-cookie-prefix-cwe384-sec/audit")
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


@router.get("/network/http-cookie-prefix-cwe384-sec/report.md")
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

"""Enterprise HTTP Strict Nonce CSP (strict-dynamic) & Trusted-Types DOM-XSS Edge WAF Auditor.

Standard: W3C CSP Level 3 / Trusted Types / OWASP ASVS V14.4 / NIST SP 800-53 SC-18
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_CSP_STRICT_TRUSTED_TYPES_SEC = [
    ('gateway_name', 'Edge WAF or reverse proxy hostname', 'text'),
    ('csp_nonce_strict_dynamic', 'True when per-request cryptographic nonces and strict-dynamic are enforced', 'bool'),
    ('unsafe_inline_eval_banned', 'True when unsafe-inline, unsafe-eval, and wildcard script sources are banned', 'bool'),
    ('object_base_uri_locked', "True when object-src 'none' and base-uri 'none' are enforced", 'bool'),
    ('trusted_types_enforced', "True when require-trusted-types-for 'script' is enforced", 'bool'),
    ('csp_violation_reporting_active', 'True when CSP report-to violation telemetry feeds SOC SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('csp_nonce_strict_dynamic', "Per-Request Cryptographic Nonce & 'strict-dynamic' Enforced in script-src", 25, "Emit a fresh 128-bit cryptographic nonce per response with script-src 'nonce-...' 'strict-dynamic' instead of host allowlists."),
    ('unsafe_inline_eval_banned', "script-src Bans 'unsafe-inline', 'unsafe-eval' & Wildcard https: Sources", 25, "Remove 'unsafe-inline', 'unsafe-eval', and broad https:/data: wildcards from Content-Security-Policy script-src."),
    ('object_base_uri_locked', "object-src 'none' & base-uri 'none' Enforced Against Base-Tag Hijacking", 25, "Enforce object-src 'none' and base-uri 'none' (or 'self') to prevent plugin execution and relative-script base-tag hijacking."),
    ('trusted_types_enforced', "require-trusted-types-for 'script' Enforced for DOM-XSS Sink Protection", 15, "Add require-trusted-types-for 'script' to lock dangerous DOM sinks (innerHTML, document.write, eval) behind vetted policies."),
    ('csp_violation_reporting_active', 'CSP report-to / Reporting-Endpoints Telemetry Forwarded to SOC SIEM', 10, 'Configure Reporting-Endpoints and CSP report-to collectors feeding violation spikes directly into SOC SIEM.'),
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
        raw_items = [{'gateway_name': 'waf-web-edge-01.example.com', 'csp_nonce_strict_dynamic': True, 'unsafe_inline_eval_banned': True, 'object_base_uri_locked': True, 'trusted_types_enforced': True, 'csp_violation_reporting_active': True}, {'gateway_name': 'waf-legacy-spa-02.example.org', 'csp_nonce_strict_dynamic': False, 'unsafe_inline_eval_banned': False, 'object_base_uri_locked': False, 'trusted_types_enforced': False, 'csp_violation_reporting_active': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV147D',
        "title": 'Enterprise HTTP Strict Nonce CSP (strict-dynamic) & Trusted-Types DOM-XSS Edge WAF Auditor',
        "standard": 'W3C CSP Level 3 / Trusted Types / OWASP ASVS V14.4 / NIST SP 800-53 SC-18',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-csp-strict-trusted-types-sec/audit")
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


@router.get("/network/http-csp-strict-trusted-types-sec/report.md")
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

"""Enterprise HTTP Verb Tampering (CWE-650) & Method-Override Header Edge WAF Auditor.

Standard: CWE-650 / RFC 9110 Section 9 / OWASP ASVS V14.5 / NIST SP 800-53 AC-3
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_VERB_TAMPER_CWE650_SEC = [
    ('gateway_name', 'Edge WAF or API gateway hostname', 'text'),
    ('trace_track_debug_blocked', 'True when TRACE, TRACK, DEBUG, and CONNECT are blocked at the edge', 'bool'),
    ('method_override_headers_stripped', 'True when untrusted method-override headers and query params are stripped', 'bool'),
    ('per_route_verb_allowlist', 'True when strict per-route HTTP method allowlists are enforced', 'bool'),
    ('head_auth_parity_enforced', 'True when HEAD requests enforce identical auth/ACL rules as GET', 'bool'),
    ('verb_tamper_telemetry_logged', 'True when blocked verb-tampering attempts are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('trace_track_debug_blocked', 'HTTP TRACE, TRACK, DEBUG & Proxy CONNECT Methods Blocked at Edge', 25, 'Return HTTP 405 Method Not Allowed for TRACE, TRACK, DEBUG, and non-proxy CONNECT requests at the edge WAF.'),
    ('method_override_headers_stripped', 'Untrusted X-HTTP-Method-Override, X-Method-Override & _method Stripped', 25, 'Strip or reject X-HTTP-Method-Override, X-HTTP-Method, X-Method-Override, and ?_method= query overrides on external requests.'),
    ('per_route_verb_allowlist', 'Strict Per-Route HTTP Method Allowlist Enforced (Default Deny)', 25, 'Enforce explicit method allowlists per API path (e.g., GET/POST only) so HEAD or custom verbs cannot bypass RBAC gates.'),
    ('head_auth_parity_enforced', 'HEAD Request Authorization & ACL Parity Enforced with GET', 15, 'Ensure WAF and gateway ACLs evaluate HEAD with identical authentication and authorization rules as GET.'),
    ('verb_tamper_telemetry_logged', 'Blocked Verb-Tampering & Override Attempts Logged to SIEM', 10, 'Log HTTP 405 verb-tampering blocks and stripped method-override headers with client IP and target route to SIEM.'),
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
        raw_items = [{'gateway_name': 'waf-api-edge-01.example.com', 'trace_track_debug_blocked': True, 'method_override_headers_stripped': True, 'per_route_verb_allowlist': True, 'head_auth_parity_enforced': True, 'verb_tamper_telemetry_logged': True}, {'gateway_name': 'waf-legacy-portal-02.example.org', 'trace_track_debug_blocked': False, 'method_override_headers_stripped': False, 'per_route_verb_allowlist': False, 'head_auth_parity_enforced': False, 'verb_tamper_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV146B',
        "title": 'Enterprise HTTP Verb Tampering (CWE-650) & Method-Override Header Edge WAF Auditor',
        "standard": 'CWE-650 / RFC 9110 Section 9 / OWASP ASVS V14.5 / NIST SP 800-53 AC-3',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-verb-tamper-cwe650-sec/audit")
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


@router.get("/network/http-verb-tamper-cwe650-sec/report.md")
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

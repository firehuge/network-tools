"""Enterprise OAuth 2.0 (RFC 9207 iss) Mix-Up Defense & OIDC state/nonce Replay Edge API Gateway Auditor.

Standard: RFC 9207 / RFC 9700 OAuth 2.0 Security BCP / OIDC Core / NIST SP 800-63B
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_OAUTH2_RFC9207_MIXUP_OIDC_SEC = [
    ('gateway_name', 'Edge API gateway or OIDC reverse proxy hostname', 'text'),
    ('rfc9207_iss_param_validated', 'True when RFC 9207 iss parameter validation defeats IdP mix-up attacks', 'bool'),
    ('oidc_state_nonce_verified', 'True when single-use session-bound OIDC state and nonce are enforced', 'bool'),
    ('implicit_response_type_blocked', 'True when legacy implicit and password grants are blocked per RFC 9700', 'bool'),
    ('exact_redirect_uri_pinned', 'True when exact redirect_uri string matching is enforced', 'bool'),
    ('oauth_mixup_telemetry_logged', 'True when OAuth mix-up and replay blocks are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('rfc9207_iss_param_validated', 'RFC 9207 Authorization Response iss Parameter Enforced Against Expected Issuer', 25, 'Validate the RFC 9207 iss parameter on every OAuth 2.0 callback against the exact issuer configured for that authorization flow.'),
    ('oidc_state_nonce_verified', 'High-Entropy OIDC state & nonce Bound to User Session & Single-Use', 25, 'Enforce cryptographically random single-use state and nonce parameters bound to the user browser session to stop login CSRF and replay.'),
    ('implicit_response_type_blocked', 'Legacy Implicit Grant (response_type=token/id_token) Blocked at Edge', 25, 'Reject response_type=token and password-grant flows at the API gateway per RFC 9700; enforce Authorization Code + PKCE S256.'),
    ('exact_redirect_uri_pinned', 'Exact redirect_uri String Matching Enforced (Zero Wildcards/Subdomain Globs)', 15, 'Enforce exact byte-for-byte redirect_uri allowlist matching with zero open-redirect or path-prefix wildcards.'),
    ('oauth_mixup_telemetry_logged', 'Rejected OAuth iss Mismatches & Replay Callbacks Logged to SOC SIEM', 10, 'Log RFC 9207 iss mismatches, invalid state/nonce replays, and blocked implicit-flow attempts to SIEM.'),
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
        raw_items = [{'gateway_name': 'gw-oidc-edge-01.example.com', 'rfc9207_iss_param_validated': True, 'oidc_state_nonce_verified': True, 'implicit_response_type_blocked': True, 'exact_redirect_uri_pinned': True, 'oauth_mixup_telemetry_logged': True}, {'gateway_name': 'gw-legacy-oauth-02.example.net', 'rfc9207_iss_param_validated': False, 'oidc_state_nonce_verified': False, 'implicit_response_type_blocked': False, 'exact_redirect_uri_pinned': False, 'oauth_mixup_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV150C',
        "title": 'Enterprise OAuth 2.0 (RFC 9207 iss) Mix-Up Defense & OIDC state/nonce Replay Edge API Gateway Auditor',
        "standard": 'RFC 9207 / RFC 9700 OAuth 2.0 Security BCP / OIDC Core / NIST SP 800-63B',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/oauth2-rfc9207-mixup-oidc-sec/audit")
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


@router.get("/network/oauth2-rfc9207-mixup-oidc-sec/report.md")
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

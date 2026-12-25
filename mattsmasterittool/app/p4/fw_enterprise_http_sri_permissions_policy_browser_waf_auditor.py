"""Enterprise HTTP Subresource Integrity (SRI) & Permissions-Policy Browser-Hardening Edge WAF Auditor.

Standard: W3C SRI / W3C Permissions Policy / OWASP ASVS V14.2 / NIST SP 800-53 SI-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_SRI_PERMISSIONS_POLICY_SEC = [
    ('gateway_name', 'Edge WAF or reverse proxy hostname', 'text'),
    ('sri_sha384_required_third_party', 'True when third-party scripts/styles require SHA-384 SRI hashes', 'bool'),
    ('permissions_policy_camera_mic_locked', 'True when Permissions-Policy locks camera, microphone, and display-capture', 'bool'),
    ('permissions_policy_geo_payment_locked', 'True when Permissions-Policy locks geolocation, payment, and USB APIs', 'bool'),
    ('interest_cohort_browsing_topics_off', 'True when browsing-topics and motion sensors are disabled in Permissions-Policy', 'bool'),
    ('sri_policy_drift_logged_siem', 'True when SRI and Permissions-Policy drift alerts feed SOC SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('sri_sha384_required_third_party', 'Third-Party Script/Style Tags Require SRI integrity=sha384- & crossorigin', 25, 'Enforce CSP require-sri-for / build-gate verification so every external CDN script and stylesheet carries SHA-384 integrity hashes.'),
    ('permissions_policy_camera_mic_locked', 'Permissions-Policy Restricts camera=(), microphone=() & display-capture=()', 25, 'Emit Permissions-Policy locking camera, microphone, and display-capture to () or explicit allowlisted origins.'),
    ('permissions_policy_geo_payment_locked', 'Permissions-Policy Restricts geolocation=(), payment=() & usb=()', 25, 'Deny geolocation, payment, usb, bluetooth, and serial Web APIs via Permissions-Policy on standard enterprise web apps.'),
    ('interest_cohort_browsing_topics_off', 'Permissions-Policy Disables browsing-topics=() & Privacy-Leaking Sensors', 15, 'Disable browsing-topics, accelerometer, gyroscope, and magnetometer via Permissions-Policy to minimize browser fingerprinting.'),
    ('sri_policy_drift_logged_siem', 'Missing SRI Hashes & Browser Policy Drift Alerts Logged to SIEM', 10, 'Monitor HTML responses at edge inspection/CI gates and alert SIEM on unhashed external scripts or missing Permissions-Policy headers.'),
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
        raw_items = [{'gateway_name': 'waf-portal-edge-01.example.com', 'sri_sha384_required_third_party': True, 'permissions_policy_camera_mic_locked': True, 'permissions_policy_geo_payment_locked': True, 'interest_cohort_browsing_topics_off': True, 'sri_policy_drift_logged_siem': True}, {'gateway_name': 'waf-legacy-web-02.example.org', 'sri_sha384_required_third_party': False, 'permissions_policy_camera_mic_locked': False, 'permissions_policy_geo_payment_locked': False, 'interest_cohort_browsing_topics_off': False, 'sri_policy_drift_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV148B',
        "title": 'Enterprise HTTP Subresource Integrity (SRI) & Permissions-Policy Browser-Hardening Edge WAF Auditor',
        "standard": 'W3C SRI / W3C Permissions Policy / OWASP ASVS V14.2 / NIST SP 800-53 SI-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-sri-permissions-policy-sec/audit")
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


@router.get("/network/http-sri-permissions-policy-sec/report.md")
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

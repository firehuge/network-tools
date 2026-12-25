"""Enterprise HTTP ReDoS (CWE-1333) & JSON/XML Nesting-Depth Algorithmic DoS Edge WAF Auditor.

Standard: CWE-1333 / CWE-407 / OWASP API4:2023 / NIST SP 800-53 SC-5
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_REDOS_CWE1333_JSON_DEPTH_SEC = [
    ('gateway_name', 'Edge WAF or API gateway hostname', 'text'),
    ('linear_time_regex_engine', 'True when WAF uses a linear-time regex engine such as RE2 or Hyperscan', 'bool'),
    ('json_nesting_depth_capped', 'True when JSON/XML nesting depth is capped at <= 32 levels', 'bool'),
    ('field_length_and_key_count_capped', 'True when per-field length and object key count ceilings are enforced', 'bool'),
    ('per_request_eval_timeout_enforced', 'True when per-request WAF inspection CPU/step budgets are enforced', 'bool'),
    ('redos_complexity_telemetry_logged', 'True when ReDoS and deep-nesting DoS blocks are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('linear_time_regex_engine', 'WAF Uses Linear-Time Non-Backtracking Regex Engine (RE2/Hyperscan)', 25, 'Run WAF inspection rules on a linear-time regex engine (RE2 or Hyperscan) to eliminate catastrophic backtracking stalls.'),
    ('json_nesting_depth_capped', 'Maximum JSON/XML Nesting Depth Capped (<= 32 Levels) at Edge', 25, 'Reject JSON or XML request payloads exceeding 32 nesting levels with HTTP 400/413 before reaching application parsers.'),
    ('field_length_and_key_count_capped', 'Per-Field String Length & Maximum Object Key Count Enforced', 25, 'Cap individual query/header/JSON string lengths and total object key counts to defeat ReDoS and hash-collision floods.'),
    ('per_request_eval_timeout_enforced', 'Per-Request WAF Inspection CPU/Step Budget Timeout Active', 15, 'Enforce a strict per-request WAF rule evaluation budget (e.g., <= 5ms) with fail-safe telemetry and circuit-breaking.'),
    ('redos_complexity_telemetry_logged', 'Blocked ReDoS & Deep-Nesting DoS Attempts Logged to SIEM', 10, 'Log CWE-1333 ReDoS budget triggers and nesting-depth rejections with client IP and URI to SOC SIEM.'),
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
        raw_items = [{'gateway_name': 'waf-edge-core-01.example.com', 'linear_time_regex_engine': True, 'json_nesting_depth_capped': True, 'field_length_and_key_count_capped': True, 'per_request_eval_timeout_enforced': True, 'redos_complexity_telemetry_logged': True}, {'gateway_name': 'waf-legacy-pcre-02.example.org', 'linear_time_regex_engine': False, 'json_nesting_depth_capped': False, 'field_length_and_key_count_capped': False, 'per_request_eval_timeout_enforced': False, 'redos_complexity_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV146D',
        "title": 'Enterprise HTTP ReDoS (CWE-1333) & JSON/XML Nesting-Depth Algorithmic DoS Edge WAF Auditor',
        "standard": 'CWE-1333 / CWE-407 / OWASP API4:2023 / NIST SP 800-53 SC-5',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-redos-cwe1333-json-depth-sec/audit")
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


@router.get("/network/http-redos-cwe1333-json-depth-sec/report.md")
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

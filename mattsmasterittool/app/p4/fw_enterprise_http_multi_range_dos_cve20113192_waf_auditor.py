"""Enterprise HTTP Overlapping Multi-Range Header DoS (CVE-2011-3192) & Content-Range Edge WAF Auditor.

Standard: RFC 9110 Section 14 / CVE-2011-3192 / OWASP API4:2023 / NIST SP 800-53 SC-5
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_MULTI_RANGE_DOS_SEC = [
    ('gateway_name', 'Edge WAF or CDN hostname', 'text'),
    ('max_range_segments_capped', 'True when HTTP Range headers are capped at <= 5 segments', 'bool'),
    ('overlapping_ranges_rejected', 'True when overlapping or unsorted byte-range requests are rejected', 'bool'),
    ('legacy_request_range_stripped', 'True when deprecated Request-Range headers are stripped at the edge', 'bool'),
    ('range_disabled_dynamic_api', 'True when Range slicing is disabled on dynamic API/HTML routes', 'bool'),
    ('range_dos_telemetry_logged', 'True when multi-range DoS blocks are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('max_range_segments_capped', 'Maximum HTTP Range Header Segments Capped (<= 5 Ranges per Request)', 25, 'Cap inbound Range headers to at most 5 byte-range specs and reject excessive multi-range lists with HTTP 416 or 400.'),
    ('overlapping_ranges_rejected', 'Overlapping & Reverse-Order Byte-Range Specs Rejected at Edge WAF', 25, 'Inspect Range headers at the edge and drop overlapping or unsorted byte-range specs that amplify origin memory/CPU usage.'),
    ('legacy_request_range_stripped', 'Legacy Request-Range Header Stripped to Prevent Range-Filter Bypass', 25, 'Strip deprecated Request-Range headers so attackers cannot bypass Range-header WAF limits on legacy origin servers.'),
    ('range_disabled_dynamic_api', 'Byte-Range Slicing Disabled on Dynamic JSON/HTML Endpoints', 15, 'Ignore or strip Range headers on dynamic API/HTML routes where partial-content slicing is unnecessary.'),
    ('range_dos_telemetry_logged', 'Blocked Multi-Range DoS & HTTP 416 Floods Logged to SOC SIEM', 10, 'Log multi-range DoS blocks and HTTP 416 spikes with source IP and range count to SOC SIEM.'),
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
        raw_items = [{'gateway_name': 'cdn-waf-media-01.example.com', 'max_range_segments_capped': True, 'overlapping_ranges_rejected': True, 'legacy_request_range_stripped': True, 'range_disabled_dynamic_api': True, 'range_dos_telemetry_logged': True}, {'gateway_name': 'cdn-legacy-files-02.example.org', 'max_range_segments_capped': False, 'overlapping_ranges_rejected': False, 'legacy_request_range_stripped': False, 'range_disabled_dynamic_api': False, 'range_dos_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV149B',
        "title": 'Enterprise HTTP Overlapping Multi-Range Header DoS (CVE-2011-3192) & Content-Range Edge WAF Auditor',
        "standard": 'RFC 9110 Section 14 / CVE-2011-3192 / OWASP API4:2023 / NIST SP 800-53 SC-5',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-multi-range-dos-sec/audit")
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


@router.get("/network/http-multi-range-dos-sec/report.md")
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

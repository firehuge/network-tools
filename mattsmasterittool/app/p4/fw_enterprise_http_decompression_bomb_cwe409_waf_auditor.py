"""Enterprise HTTP GZIP/Brotli/Zstd Decompression Bomb (CWE-409) & Nested-Archive Edge WAF Auditor.

Standard: CWE-409 / RFC 9110 Content-Encoding / OWASP API4:2023 / NIST SP 800-53 SC-5
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_DECOMP_BOMB_CWE409_SEC = [
    ('gateway_name', 'Edge WAF or reverse proxy hostname', 'text'),
    ('inflation_ratio_capped', 'True when decompression inflation ratio is capped at the WAF', 'bool'),
    ('max_inflated_bytes_enforced', 'True when a hard maximum decompressed byte limit aborts with HTTP 413', 'bool'),
    ('nested_content_encoding_blocked', 'True when stacked/nested Content-Encoding headers are rejected', 'bool'),
    ('archive_upload_zipbomb_inspected', 'True when uploaded archives are scanned for zip-bomb expansion', 'bool'),
    ('decomp_bomb_telemetry_logged', 'True when aborted CWE-409 decompression-bomb attempts are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('inflation_ratio_capped', 'Decompression Inflation Ratio Capped (<= 100:1) at Edge WAF', 25, 'Enforce a strict compressed-to-decompressed expansion ratio cap (e.g., <= 100:1) before forwarding payloads to upstream workers.'),
    ('max_inflated_bytes_enforced', 'Hard Maximum Decompressed Payload Byte Limit Enforced', 25, 'Set a hard streaming decompressed byte ceiling (e.g., 10 MB) and abort with HTTP 413 Payload Too Large once exceeded.'),
    ('nested_content_encoding_blocked', 'Stacked/Nested Content-Encoding Chains (gzip, gzip, br) Rejected', 25, 'Reject requests with stacked or duplicate Content-Encoding layers (depth > 1) that multiply expansion ratios exponentially.'),
    ('archive_upload_zipbomb_inspected', 'Uploaded ZIP/GZIP/TAR Archives Checked for Entry-Count & Bomb Expansion', 15, 'Inspect multipart archive uploads for excessive file counts, overlapping ZIP entries, and extreme expansion ratios.'),
    ('decomp_bomb_telemetry_logged', 'Aborted Decompression-Bomb & HTTP 413 Events Logged to SIEM', 10, 'Log aborted CWE-409 decompression-bomb requests with client IP, encoding chain, and expansion ratio to SIEM.'),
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
        raw_items = [{'gateway_name': 'waf-ingress-edge-01.example.com', 'inflation_ratio_capped': True, 'max_inflated_bytes_enforced': True, 'nested_content_encoding_blocked': True, 'archive_upload_zipbomb_inspected': True, 'decomp_bomb_telemetry_logged': True}, {'gateway_name': 'waf-unbounded-proxy-02.example.org', 'inflation_ratio_capped': False, 'max_inflated_bytes_enforced': False, 'nested_content_encoding_blocked': False, 'archive_upload_zipbomb_inspected': False, 'decomp_bomb_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV145D',
        "title": 'Enterprise HTTP GZIP/Brotli/Zstd Decompression Bomb (CWE-409) & Nested-Archive Edge WAF Auditor',
        "standard": 'CWE-409 / RFC 9110 Content-Encoding / OWASP API4:2023 / NIST SP 800-53 SC-5',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-decomp-bomb-cwe409-sec/audit")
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


@router.get("/network/http-decomp-bomb-cwe409-sec/report.md")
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

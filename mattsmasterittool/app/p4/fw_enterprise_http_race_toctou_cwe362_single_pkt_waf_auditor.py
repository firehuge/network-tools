"""Enterprise HTTP Race Condition / TOCTOU (CWE-362) & HTTP/2 Single-Packet Attack Edge WAF Auditor.

Standard: CWE-362 / CWE-367 / OWASP API4:2023 / NIST SP 800-53 SC-5
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_RACE_TOCTOU_CWE362_SEC = [
    ('gateway_name', 'Edge WAF or API gateway hostname', 'text'),
    ('idempotency_key_enforced', 'True when Idempotency-Key deduplication is enforced on sensitive mutations', 'bool'),
    ('per_session_concurrency_capped', 'True when per-session concurrent mutation requests are serialized or capped', 'bool'),
    ('h2_single_packet_burst_mitigated', 'True when HTTP/2 single-packet multi-stream burst attacks are mitigated', 'bool'),
    ('duplicate_nonce_replay_blocked', 'True when one-time nonces or If-Match ETags prevent replay races', 'bool'),
    ('race_burst_telemetry_logged', 'True when sub-10ms race-burst attempts are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('idempotency_key_enforced', 'Idempotency-Key Header Required on Financial & State-Mutating Endpoints', 25, 'Require unique UUID Idempotency-Key headers with replay-window deduplication on checkout, coupon, and transfer POST routes.'),
    ('per_session_concurrency_capped', 'Per-Session / Per-Token Concurrent Mutation Limit Enforced', 25, 'Cap simultaneous in-flight state-changing requests per session/JWT to 1 on critical endpoints to neutralize TOCTOU windows.'),
    ('h2_single_packet_burst_mitigated', 'HTTP/2 Single-Packet Multi-Stream Burst De-Multiplexing Active', 25, 'Detect and serialize synchronized HTTP/2 multi-stream bursts arriving in a single TCP segment targeting identical mutation URIs.'),
    ('duplicate_nonce_replay_blocked', 'One-Time Anti-Replay Nonce & ETag/If-Match Optimistic Locking Checked', 15, 'Validate one-time action nonces or If-Match ETags at the API gateway before forwarding concurrent mutations.'),
    ('race_burst_telemetry_logged', 'Synchronized Race-Burst Anomalies Alerted to SOC/SIEM', 10, 'Emit structured WAF telemetry when sub-10ms concurrent duplicate POST bursts hit sensitive endpoints.'),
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
        raw_items = [{'gateway_name': 'waf-api-payments-01.example.com', 'idempotency_key_enforced': True, 'per_session_concurrency_capped': True, 'h2_single_packet_burst_mitigated': True, 'duplicate_nonce_replay_blocked': True, 'race_burst_telemetry_logged': True}, {'gateway_name': 'waf-legacy-shop-02.example.org', 'idempotency_key_enforced': False, 'per_session_concurrency_capped': False, 'h2_single_packet_burst_mitigated': False, 'duplicate_nonce_replay_blocked': False, 'race_burst_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV145B',
        "title": 'Enterprise HTTP Race Condition / TOCTOU (CWE-362) & HTTP/2 Single-Packet Attack Edge WAF Auditor',
        "standard": 'CWE-362 / CWE-367 / OWASP API4:2023 / NIST SP 800-53 SC-5',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-race-toctou-cwe362-sec/audit")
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


@router.get("/network/http-race-toctou-cwe362-sec/report.md")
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

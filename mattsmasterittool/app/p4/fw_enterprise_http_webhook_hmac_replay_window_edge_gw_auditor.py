"""Enterprise Webhook HMAC-SHA256 Signature, Replay-Window (<=300s) & Egress-IP Pinning Edge API Gateway Auditor.

Standard: Standard Webhooks Spec / OWASP API2:2023 / NIST SP 800-53 SC-8 / AU-10
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_WEBHOOK_HMAC_REPLAY_GW_SEC = [
    ('gateway_name', 'Edge API gateway or webhook proxy hostname', 'text'),
    ('hmac_sha256_const_time_verified', 'True when constant-time HMAC-SHA256 signature verification is enforced', 'bool'),
    ('timestamp_replay_window_300s', 'True when <= 300s timestamp windows and delivery-ID deduplication are enforced', 'bool'),
    ('sender_ip_or_mtls_pinned', 'True when webhook ingress pins provider CIDRs or mTLS certificates', 'bool'),
    ('outbound_webhook_ssrf_egress_fw', 'True when outbound webhook egress blocks RFC 1918 and metadata targets', 'bool'),
    ('webhook_sig_failures_logged', 'True when invalid webhook signatures and replays are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('hmac_sha256_const_time_verified', 'Inbound Webhooks Enforce Constant-Time HMAC-SHA256 Signature Verification', 25, 'Verify inbound webhook signatures over the raw body + timestamp using constant-time HMAC-SHA256 comparison at the API gateway.'),
    ('timestamp_replay_window_300s', 'Webhook Timestamp Skew Window Enforced (<= 300s) with Delivery-ID Dedupe', 25, 'Reject webhooks older than 300 seconds and deduplicate webhook-id / delivery-id nonces in a short-lived replay cache.'),
    ('sender_ip_or_mtls_pinned', 'Webhook Ingress Endpoints Pin Known Provider CIDR Allowlists or mTLS', 25, 'Restrict inbound webhook routes to verified provider egress CIDR blocks or mutual-TLS client certificates.'),
    ('outbound_webhook_ssrf_egress_fw', 'Outbound Webhook Egress Proxy Blocks RFC 1918, Loopback & Link-Local Targets', 15, 'Route outbound customer webhooks through a dedicated egress proxy that blocks private RFC 1918, loopback, and cloud metadata IPs.'),
    ('webhook_sig_failures_logged', 'Invalid Webhook Signatures & Replay Attempts Alerted to SOC SIEM', 10, 'Log HMAC verification failures, expired timestamps, and replay-ID collisions with source IP and endpoint to SOC SIEM.'),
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
        raw_items = [{'gateway_name': 'gw-webhooks-edge-01.example.com', 'hmac_sha256_const_time_verified': True, 'timestamp_replay_window_300s': True, 'sender_ip_or_mtls_pinned': True, 'outbound_webhook_ssrf_egress_fw': True, 'webhook_sig_failures_logged': True}, {'gateway_name': 'gw-legacy-hooks-02.example.org', 'hmac_sha256_const_time_verified': False, 'timestamp_replay_window_300s': False, 'sender_ip_or_mtls_pinned': False, 'outbound_webhook_ssrf_egress_fw': False, 'webhook_sig_failures_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV150D',
        "title": 'Enterprise Webhook HMAC-SHA256 Signature, Replay-Window (<=300s) & Egress-IP Pinning Edge API Gateway Auditor',
        "standard": 'Standard Webhooks Spec / OWASP API2:2023 / NIST SP 800-53 SC-8 / AU-10',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-webhook-hmac-replay-gw-sec/audit")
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


@router.get("/network/http-webhook-hmac-replay-gw-sec/report.md")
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

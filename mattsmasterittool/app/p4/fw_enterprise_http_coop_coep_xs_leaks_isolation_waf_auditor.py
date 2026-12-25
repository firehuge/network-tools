"""Enterprise HTTP COOP/COEP Cross-Origin Isolation & XS-Leaks / Spectre Side-Channel Edge WAF Auditor.

Standard: W3C COOP/COEP / Fetch Metadata / OWASP XS-Leaks / NIST SP 800-53 SC-39
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_COOP_COEP_XSLEAKS_SEC = [
    ('gateway_name', 'Edge WAF or reverse proxy hostname', 'text'),
    ('coop_same_origin_enforced', 'True when Cross-Origin-Opener-Policy: same-origin is enforced', 'bool'),
    ('coep_require_corp_enforced', 'True when Cross-Origin-Embedder-Policy: require-corp or credentialless is enforced', 'bool'),
    ('origin_agent_cluster_enabled', 'True when Origin-Agent-Cluster: ?1 isolates sensitive subdomains', 'bool'),
    ('xs_leaks_fetch_metadata_guard', 'True when Fetch Metadata rules block cross-site XS-Leaks probes', 'bool'),
    ('xs_leaks_telemetry_logged_siem', 'True when COOP/COEP reports and XS-Leaks probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('coop_same_origin_enforced', 'Cross-Origin-Opener-Policy: same-origin Enforced on Authenticated Routes', 25, 'Set Cross-Origin-Opener-Policy: same-origin to sever window.opener references and isolate browsing context groups.'),
    ('coep_require_corp_enforced', 'Cross-Origin-Embedder-Policy: require-corp (or credentialless) Enforced', 25, 'Emit Cross-Origin-Embedder-Policy: require-corp (or credentialless) to achieve full cross-origin process isolation against Spectre.'),
    ('origin_agent_cluster_enabled', 'Origin-Agent-Cluster: ?1 Header Emitted for Subdomain Process Isolation', 25, 'Send Origin-Agent-Cluster: ?1 so browsers isolate sensitive subdomains into dedicated OS renderer processes.'),
    ('xs_leaks_fetch_metadata_guard', 'Sec-Fetch-Site / Sec-Fetch-Mode Guard Blocks Cross-Site Timing & Frame Probes', 15, 'Enforce Fetch Metadata isolation rules rejecting cross-site navigation/subresource probes against authenticated search/export routes.'),
    ('xs_leaks_telemetry_logged_siem', 'Cross-Origin Isolation Violations & XS-Leaks Probes Logged to SIEM', 10, 'Configure COOP/COEP report-to endpoints and WAF Fetch-Metadata blocks feeding SOC SIEM.'),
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
        raw_items = [{'gateway_name': 'waf-isolated-app-01.example.com', 'coop_same_origin_enforced': True, 'coep_require_corp_enforced': True, 'origin_agent_cluster_enabled': True, 'xs_leaks_fetch_metadata_guard': True, 'xs_leaks_telemetry_logged_siem': True}, {'gateway_name': 'waf-legacy-iframe-02.example.net', 'coop_same_origin_enforced': False, 'coep_require_corp_enforced': False, 'origin_agent_cluster_enabled': False, 'xs_leaks_fetch_metadata_guard': False, 'xs_leaks_telemetry_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV148C',
        "title": 'Enterprise HTTP COOP/COEP Cross-Origin Isolation & XS-Leaks / Spectre Side-Channel Edge WAF Auditor',
        "standard": 'W3C COOP/COEP / Fetch Metadata / OWASP XS-Leaks / NIST SP 800-53 SC-39',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-coop-coep-xsleaks-sec/audit")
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


@router.get("/network/http-coop-coep-xsleaks-sec/report.md")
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

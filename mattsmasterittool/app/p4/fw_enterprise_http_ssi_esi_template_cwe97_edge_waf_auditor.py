"""Enterprise HTTP Server-Side Includes (SSI CWE-97) & Edge-Side Includes (ESI) Injection WAF Auditor.

Standard: CWE-97 / OWASP SSI & ESI Injection / NIST SP 800-53 SI-10
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_HTTP_SSI_ESI_CWE97_SEC = [
    ('gateway_name', 'Edge WAF or CDN surrogate hostname', 'text'),
    ('ssi_directives_blocked', 'True when SSI directives (<!--#exec/include-->) are blocked in requests', 'bool'),
    ('esi_tags_blocked', 'True when untrusted <esi:include>/<esi:assign> tags are rejected at the edge', 'bool'),
    ('surrogate_control_stripped', 'True when client-supplied Surrogate-Control headers are stripped', 'bool'),
    ('upstream_esi_disabled_default', 'True when ESI parsing is disabled by default on non-ESI routes', 'bool'),
    ('ssi_esi_telemetry_logged', 'True when blocked SSI/ESI injection attempts are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('ssi_directives_blocked', 'SSI Directives (<!--#exec, <!--#include, <!--#echo) Blocked in Requests', 25, 'Block inbound query, header, and body payloads containing Server-Side Includes directives (<!--#exec, <!--#include, <!--#config).'),
    ('esi_tags_blocked', 'Untrusted ESI Markup (<esi:include, <esi:assign, <esi:vars) Rejected at Edge', 25, 'Reject or encode <esi:include>, <esi:assign>, <esi:vars>, and <esi:try> tags in client-supplied input before CDN/surrogate processing.'),
    ('surrogate_control_stripped', 'Inbound Client Surrogate-Control & Surrogate-Capability Headers Stripped', 25, 'Strip client-supplied Surrogate-Control and Surrogate-Capability headers at the edge so attackers cannot force ESI parsing.'),
    ('upstream_esi_disabled_default', 'Edge Surrogate ESI Parsing Disabled on Non-ESI Routes by Default', 15, 'Disable CDN/Varnish/Akamai ESI processing globally except on explicitly allowlisted cacheable fragment routes.'),
    ('ssi_esi_telemetry_logged', 'Blocked CWE-97 SSI & ESI Injection Probes Logged to SOC SIEM', 10, 'Emit structured WAF alerts for blocked SSI/ESI injection attempts with source IP, route, and matched directive.'),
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
        raw_items = [{'gateway_name': 'cdn-waf-edge-01.example.com', 'ssi_directives_blocked': True, 'esi_tags_blocked': True, 'surrogate_control_stripped': True, 'upstream_esi_disabled_default': True, 'ssi_esi_telemetry_logged': True}, {'gateway_name': 'cdn-legacy-surrogate-02.example.org', 'ssi_directives_blocked': False, 'esi_tags_blocked': False, 'surrogate_control_stripped': False, 'upstream_esi_disabled_default': False, 'ssi_esi_telemetry_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV147B',
        "title": 'Enterprise HTTP Server-Side Includes (SSI CWE-97) & Edge-Side Includes (ESI) Injection WAF Auditor',
        "standard": 'CWE-97 / OWASP SSI & ESI Injection / NIST SP 800-53 SI-10',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/http-ssi-esi-cwe97-sec/audit")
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


@router.get("/network/http-ssi-esi-cwe97-sec/report.md")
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

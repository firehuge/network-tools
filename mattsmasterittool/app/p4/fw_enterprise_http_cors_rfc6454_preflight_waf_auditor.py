"""HTTP CORS Origin & Preflight (RFC 6454) Wildcard-Credential & Null-Origin WAF Edge Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP_CORS_RFC6454_PREFLIGHT_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("strict_origin_allowlist", "Access-Control-Allow-Origin uses exact allowlist (no arbitrary reflection)", "bool"),
    ("null_origin_blocked", "Access-Control-Allow-Origin: null rejected on authenticated endpoints", "bool"),
    ("wildcard_creds_disallowed", "Wildcard CORS (*) forbidden alongside credentials or sensitive APIs", "bool"),
    ("vary_origin_emitted", "Vary: Origin header emitted whenever CORS varies by Origin", "bool"),
    ("cors_violation_siem", "Blocked cross-origin preflight & credentialed Origin-spoof probes alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http_cors_rfc6454_preflight_records() -> list[dict[str, Any]]:
    return [{'device': 'api-waf-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.201', 'zone': 'public-api', 'strict_origin_allowlist': True, 'null_origin_blocked': True, 'wildcard_creds_disallowed': True, 'vary_origin_emitted': True, 'cors_violation_siem': True}, {'device': 'portal-gw-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.202', 'zone': 'app-dmz', 'strict_origin_allowlist': False, 'null_origin_blocked': False, 'wildcard_creds_disallowed': False, 'vary_origin_emitted': False, 'cors_violation_siem': False}, {'device': 'adc-waf-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.203', 'zone': 'ext-api', 'strict_origin_allowlist': True, 'null_origin_blocked': True, 'wildcard_creds_disallowed': True, 'vary_origin_emitted': True, 'cors_violation_siem': True}, {'device': 'edge-gw-04.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.204', 'zone': 'partner-api', 'strict_origin_allowlist': True, 'null_origin_blocked': False, 'wildcard_creds_disallowed': True, 'vary_origin_emitted': False, 'cors_violation_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("strict_origin_allowlist")):
        passed += 1
    else:
        findings.append({"control": "strict_origin_allowlist", "issue": "Reflecting arbitrary Origin headers with credentials lets any malicious site read authenticated API responses", "remediation": "Replace dynamic Origin reflection with an exact, case-sensitive HTTPS origin allowlist"})
    if bool(rec.get("null_origin_blocked")):
        passed += 1
    else:
        findings.append({"control": "null_origin_blocked", "issue": "Sandboxed iframes and local files send Origin: null, bypassing weak CORS checks when null is trusted", "remediation": "Never allow Origin: null on endpoints that set Access-Control-Allow-Credentials: true"})
    if bool(rec.get("wildcard_creds_disallowed")):
        passed += 1
    else:
        findings.append({"control": "wildcard_creds_disallowed", "issue": "Overly broad wildcard CORS policies expose internal/authenticated APIs to cross-origin scraping", "remediation": "Restrict Access-Control-Allow-Origin: * strictly to public unauthenticated static assets"})
    if bool(rec.get("vary_origin_emitted")):
        passed += 1
    else:
        findings.append({"control": "vary_origin_emitted", "issue": "Omitting Vary: Origin lets shared CDNs serve one origin's CORS headers to unrelated callers", "remediation": "Emit Vary: Origin on every dynamic CORS response so CDN/proxy caches key correctly"})
    if bool(rec.get("cors_violation_siem")):
        passed += 1
    else:
        findings.append({"control": "cors_violation_siem", "issue": "Unlogged CORS rejections hide active cross-origin data-exfiltration reconnaissance", "remediation": "Log and alert repeated unauthorized CORS preflight/Origin mismatches to SIEM"})

    total = 5
    score = int(round((passed / total) * 100)) if total else 100
    if score == 100:
        risk_level = "low"
    elif score >= 80:
        risk_level = "medium"
    elif score >= 40:
        risk_level = "high"
    else:
        risk_level = "critical"
    out = dict(rec)
    out.update({
        "passed_controls": passed,
        "total_controls": total,
        "score": score,
        "risk_level": risk_level,
        "findings_count": len(findings),
        "findings": findings,
    })
    return out


def audit_http_cors_rfc6454_preflight(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http_cors_rfc6454_preflight_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV133D",
        "title": "HTTP CORS Origin & Preflight (RFC 6454) Wildcard-Credential & Null-Origin WAF Edge Auditor",
        "device_count": len(items),
        "average_score": avg_score,
        "critical_count": critical_count,
        "high_count": high_count,
        "items": items,
    }


def _render_markdown(result: dict[str, Any]) -> str:
    lines = [
        f"# {result['title']}",
        "",
        f"- **Devices Audited:** {result['device_count']}",
        f"- **Average Score:** {result['average_score']}%",
        f"- **Critical / High:** {result['critical_count']} / {result['high_count']}",
        "",
        "| Device | Vendor | IP | Zone | Score | Risk | Findings |",
        "| --- | --- | --- | --- | ---: | --- | ---: |",
    ]
    for it in result["items"]:
        lines.append(
            f"| {it['device']} | {it['vendor']} | {it['mgmt_ip']} | {it['zone']} | {it['score']}% | {it['risk_level']} | {it['findings_count']} |"
        )
    return "\n".join(lines) + "\n"


@router.get("/network/http-cors-rfc6454-preflight-sec", response_class=HTMLResponse)
async def page_fwv133d(request: Request) -> HTMLResponse:
    res = audit_http_cors_rfc6454_preflight()
    rows = []
    for it in res["items"]:
        rows.append(
            "<tr>"
            f"<td>{it['device']}</td>"
            f"<td>{it['vendor']}</td>"
            f"<td>{it['mgmt_ip']}</td>"
            f"<td>{it['zone']}</td>"
            f"<td>{it['score']}%</td>"
            f"<td>{it['risk_level']}</td>"
            f"<td>{it['findings_count']}</td>"
            "</tr>"
        )
    html = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{res['title']}</title></head><body>"
        f"<h1>{res['title']}</h1>"
        f"<p>Devices: {res['device_count']} | Average Score: {res['average_score']}%</p>"
        "<table><thead><tr>"
        "<th scope=\"col\">Device</th><th scope=\"col\">Vendor</th>"
        "<th scope=\"col\">IP</th><th scope=\"col\">Zone</th>"
        "<th scope=\"col\">Score</th><th scope=\"col\">Risk</th>"
        "<th scope=\"col\">Findings</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(content=html)


@router.get("/network/http-cors-rfc6454-preflight-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv133d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http_cors_rfc6454_preflight()))


@router.post("/api/v1/network/http-cors-rfc6454-preflight-sec/audit")
async def api_audit_fwv133d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http_cors_rfc6454_preflight(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

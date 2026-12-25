"""HTTP Session Cookie (RFC 6265bis) Secure, HttpOnly, SameSite & __Host- Prefix Edge WAF Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_HTTP_COOKIE_RFC6265_SAMESITE_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("secure_flag_enforced", "All session cookies carry Secure attribute (HTTPS-only transmission)", "bool"),
    ("httponly_flag_enforced", "All auth/session cookies carry HttpOnly attribute (blocks document.cookie)", "bool"),
    ("samesite_lax_or_strict", "Session cookies enforce SameSite=Strict or SameSite=Lax (no unguarded None)", "bool"),
    ("host_prefix_pinned", "Privileged session cookies use __Host- prefix (Secure, Path=/, no Domain)", "bool"),
    ("cookie_tamper_siem", "Malformed, oversized, or duplicate-name cookie-tossing probes alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_http_cookie_rfc6265_samesite_records() -> list[dict[str, Any]]:
    return [{'device': 'edge-waf-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.31', 'zone': 'public-web', 'secure_flag_enforced': True, 'httponly_flag_enforced': True, 'samesite_lax_or_strict': True, 'host_prefix_pinned': True, 'cookie_tamper_siem': True}, {'device': 'legacy-adc-02.example.org', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '198.51.100.32', 'zone': 'portal-dmz', 'secure_flag_enforced': False, 'httponly_flag_enforced': False, 'samesite_lax_or_strict': False, 'host_prefix_pinned': False, 'cookie_tamper_siem': False}, {'device': 'cdn-waf-03.example.net', 'vendor': 'NGINX', 'mgmt_ip': '203.0.113.33', 'zone': 'app-edge', 'secure_flag_enforced': True, 'httponly_flag_enforced': True, 'samesite_lax_or_strict': True, 'host_prefix_pinned': True, 'cookie_tamper_siem': True}, {'device': 'proxy-gw-04.example.com', 'vendor': 'HAProxy', 'mgmt_ip': '192.0.2.34', 'zone': 'partner-web', 'secure_flag_enforced': True, 'httponly_flag_enforced': True, 'samesite_lax_or_strict': False, 'host_prefix_pinned': False, 'cookie_tamper_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("secure_flag_enforced")):
        passed += 1
    else:
        findings.append({"control": "secure_flag_enforced", "issue": "Session cookies lacking Secure leak in plaintext over accidental HTTP requests", "remediation": "Enforce the Secure attribute on every Set-Cookie header emitted by edge WAFs and ADCs"})
    if bool(rec.get("httponly_flag_enforced")):
        passed += 1
    else:
        findings.append({"control": "httponly_flag_enforced", "issue": "Missing HttpOnly allows any XSS payload to exfiltrate active session tokens directly", "remediation": "Enforce HttpOnly on all authentication and session cookies at the edge proxy"})
    if bool(rec.get("samesite_lax_or_strict")):
        passed += 1
    else:
        findings.append({"control": "samesite_lax_or_strict", "issue": "Omitting SameSite or defaulting to None exposes authenticated state-changing endpoints to CSRF", "remediation": "Enforce SameSite=Strict (or Lax for SSO flows) on all session cookies"})
    if bool(rec.get("host_prefix_pinned")):
        passed += 1
    else:
        findings.append({"control": "host_prefix_pinned", "issue": "Domain-scoped cookies allow compromised sibling subdomains to perform cookie-tossing fixation", "remediation": "Prefix critical session cookies with __Host- and omit the Domain attribute"})
    if bool(rec.get("cookie_tamper_siem")):
        passed += 1
    else:
        findings.append({"control": "cookie_tamper_siem", "issue": "Silent WAF cookie drops hide active session-fixation and cookie-jar overflow attacks", "remediation": "Log and alert duplicate cookie-name injections and cookie-tamper anomalies to SIEM"})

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


def audit_http_cookie_rfc6265_samesite(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_http_cookie_rfc6265_samesite_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV135C",
        "title": "HTTP Session Cookie (RFC 6265bis) Secure, HttpOnly, SameSite & __Host- Prefix Edge WAF Auditor",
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


@router.get("/network/http-cookie-rfc6265-samesite-sec", response_class=HTMLResponse)
async def page_fwv135c(request: Request) -> HTMLResponse:
    res = audit_http_cookie_rfc6265_samesite()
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


@router.get("/network/http-cookie-rfc6265-samesite-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv135c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_http_cookie_rfc6265_samesite()))


@router.post("/api/v1/network/http-cookie-rfc6265-samesite-sec/audit")
async def api_audit_fwv135c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_http_cookie_rfc6265_samesite(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

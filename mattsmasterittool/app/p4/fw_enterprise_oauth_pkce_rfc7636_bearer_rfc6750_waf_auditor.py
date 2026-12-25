"""OAuth 2.0 PKCE (RFC 7636 S256) & Bearer-in-Query-String (RFC 6750) API-Gateway WAF Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_OAUTH_PKCE_RFC7636_BEARER_RFC6750_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("pkce_s256_required", "OAuth 2.0 PKCE (RFC 7636) with code_challenge_method=S256 enforced (plain rejected)", "bool"),
    ("bearer_query_param_blocked", "RFC 6750 access_token in URL query strings blocked at edge WAF", "bool"),
    ("exact_redirect_uri_pinned", "OAuth redirect_uri uses exact string matching (no wildcard or open-redirect suffix)", "bool"),
    ("implicit_grant_disabled", "Legacy OAuth 2.0 Implicit (response_type=token) & ROPC grants disabled", "bool"),
    ("oauth_token_leak_siem", "Blocked query-string tokens & PKCE-downgrade probes alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_oauth_pkce_rfc7636_bearer_rfc6750_records() -> list[dict[str, Any]]:
    return [{'device': 'idp-waf-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.71', 'zone': 'auth-edge', 'pkce_s256_required': True, 'bearer_query_param_blocked': True, 'exact_redirect_uri_pinned': True, 'implicit_grant_disabled': True, 'oauth_token_leak_siem': True}, {'device': 'sso-gw-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.72', 'zone': 'legacy-sso', 'pkce_s256_required': False, 'bearer_query_param_blocked': False, 'exact_redirect_uri_pinned': False, 'implicit_grant_disabled': False, 'oauth_token_leak_siem': False}, {'device': 'adc-gw-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.73', 'zone': 'ext-auth', 'pkce_s256_required': True, 'bearer_query_param_blocked': True, 'exact_redirect_uri_pinned': True, 'implicit_grant_disabled': True, 'oauth_token_leak_siem': True}, {'device': 'kong-gw-04.example.com', 'vendor': 'Kong', 'mgmt_ip': '192.0.2.74', 'zone': 'partner-sso', 'pkce_s256_required': True, 'bearer_query_param_blocked': True, 'exact_redirect_uri_pinned': False, 'implicit_grant_disabled': False, 'oauth_token_leak_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("pkce_s256_required")):
        passed += 1
    else:
        findings.append({"control": "pkce_s256_required", "issue": "Without PKCE S256, intercepted authorization codes can be exchanged for tokens by malicious apps", "remediation": "Require PKCE with code_challenge_method=S256 on all public and confidential OAuth 2.0 clients"})
    if bool(rec.get("bearer_query_param_blocked")):
        passed += 1
    else:
        findings.append({"control": "bearer_query_param_blocked", "issue": "Bearer tokens passed in URL query strings leak permanently into proxy logs, browser history, and Referer headers", "remediation": "Reject requests carrying access_token in URL query parameters and require Authorization: Bearer headers"})
    if bool(rec.get("exact_redirect_uri_pinned")):
        passed += 1
    else:
        findings.append({"control": "exact_redirect_uri_pinned", "issue": "Prefix or wildcard redirect_uri matching allows attackers to steal authorization codes via open redirects", "remediation": "Enforce exact byte-for-byte redirect_uri allowlist matching at the IdP and edge gateway"})
    if bool(rec.get("implicit_grant_disabled")):
        passed += 1
    else:
        findings.append({"control": "implicit_grant_disabled", "issue": "Implicit grant exposes access tokens directly in browser URL fragments without sender-constraining", "remediation": "Disable response_type=token and password grants in favor of Authorization Code + PKCE S256"})
    if bool(rec.get("oauth_token_leak_siem")):
        passed += 1
    else:
        findings.append({"control": "oauth_token_leak_siem", "issue": "Unlogged OAuth downgrade attempts hide active authorization-code interception campaigns", "remediation": "Log and alert query-string bearer tokens, plain-PKCE attempts, and redirect_uri mismatches to SIEM"})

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


def audit_oauth_pkce_rfc7636_bearer_rfc6750(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_oauth_pkce_rfc7636_bearer_rfc6750_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV136C",
        "title": "OAuth 2.0 PKCE (RFC 7636 S256) & Bearer-in-Query-String (RFC 6750) API-Gateway WAF Auditor",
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


@router.get("/network/oauth-pkce-rfc7636-bearer-rfc6750-sec", response_class=HTMLResponse)
async def page_fwv136c(request: Request) -> HTMLResponse:
    res = audit_oauth_pkce_rfc7636_bearer_rfc6750()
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


@router.get("/network/oauth-pkce-rfc7636-bearer-rfc6750-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv136c(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_oauth_pkce_rfc7636_bearer_rfc6750()))


@router.post("/api/v1/network/oauth-pkce-rfc7636-bearer-rfc6750-sec/audit")
async def api_audit_fwv136c(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_oauth_pkce_rfc7636_bearer_rfc6750(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

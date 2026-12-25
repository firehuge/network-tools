"""API-Gateway JWT (RFC 7519 / RFC 8725) alg=none, Key-Confusion & JWKS-Pinning WAF Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_JWT_RFC7519_ALG_JWKS_PIN_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("alg_none_and_confusion_blocked", "JWT alg=none rejected & asymmetric alg pinned (blocks RS256->HS256 confusion)", "bool"),
    ("jku_x5u_jwk_headers_rejected", "Untrusted inline jwk / external jku / x5u JWT headers rejected (RFC 8725)", "bool"),
    ("kid_sanitized_no_traversal", "JWT kid header strictly allowlisted (prevents SQLi/path-traversal key lookup)", "bool"),
    ("iss_aud_exp_strictly_verified", "JWT iss, aud, exp, and nbf claims strictly enforced on every route", "bool"),
    ("jwt_forgery_probe_siem", "Blocked alg=none, jku/x5u, and signature-forgery attempts alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_jwt_rfc7519_alg_jwks_pin_records() -> list[dict[str, Any]]:
    return [{'device': 'api-gw-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.41', 'zone': 'public-api', 'alg_none_and_confusion_blocked': True, 'jku_x5u_jwk_headers_rejected': True, 'kid_sanitized_no_traversal': True, 'iss_aud_exp_strictly_verified': True, 'jwt_forgery_probe_siem': True}, {'device': 'legacy-gw-02.example.org', 'vendor': 'Kong', 'mgmt_ip': '198.51.100.42', 'zone': 'b2b-api', 'alg_none_and_confusion_blocked': False, 'jku_x5u_jwk_headers_rejected': False, 'kid_sanitized_no_traversal': False, 'iss_aud_exp_strictly_verified': False, 'jwt_forgery_probe_siem': False}, {'device': 'adc-waf-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.43', 'zone': 'ext-api', 'alg_none_and_confusion_blocked': True, 'jku_x5u_jwk_headers_rejected': True, 'kid_sanitized_no_traversal': True, 'iss_aud_exp_strictly_verified': True, 'jwt_forgery_probe_siem': True}, {'device': 'nginx-gw-04.example.com', 'vendor': 'NGINX', 'mgmt_ip': '192.0.2.44', 'zone': 'partner-api', 'alg_none_and_confusion_blocked': True, 'jku_x5u_jwk_headers_rejected': False, 'kid_sanitized_no_traversal': True, 'iss_aud_exp_strictly_verified': False, 'jwt_forgery_probe_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("alg_none_and_confusion_blocked")):
        passed += 1
    else:
        findings.append({"control": "alg_none_and_confusion_blocked", "issue": "Accepting alg=none or trusting header alg allows attackers to forge arbitrary admin JWTs", "remediation": "Pin allowed asymmetric algorithms (ES256/RS256/EdDSA) per issuer and unconditionally reject alg=none"})
    if bool(rec.get("jku_x5u_jwk_headers_rejected")):
        passed += 1
    else:
        findings.append({"control": "jku_x5u_jwk_headers_rejected", "issue": "Fetching keys from attacker-controlled jku/x5u URLs enables full auth bypass and gateway SSRF", "remediation": "Ignore inline jwk/jku/x5u headers and load keys exclusively from pre-pinned HTTPS JWKS endpoints"})
    if bool(rec.get("kid_sanitized_no_traversal")):
        passed += 1
    else:
        findings.append({"control": "kid_sanitized_no_traversal", "issue": "Unsanitized kid values let attackers point key loaders at /dev/null or inject SQL", "remediation": "Validate kid against a strict alphanumeric/UUID regex and match only against cached JWKS keys"})
    if bool(rec.get("iss_aud_exp_strictly_verified")):
        passed += 1
    else:
        findings.append({"control": "iss_aud_exp_strictly_verified", "issue": "Skipping aud or iss validation allows tokens from one tenant/app to access another API", "remediation": "Enforce exact iss, aud, exp, and nbf validation with <= 60s clock skew at the API gateway"})
    if bool(rec.get("jwt_forgery_probe_siem")):
        passed += 1
    else:
        findings.append({"control": "jwt_forgery_probe_siem", "issue": "Silent 401s on malformed JWT headers hide active authentication-bypass exploitation", "remediation": "Log and alert JWT alg=none, jku/x5u, kid anomaly, and signature-failure spikes to SIEM"})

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


def audit_jwt_rfc7519_alg_jwks_pin(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_jwt_rfc7519_alg_jwks_pin_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV135D",
        "title": "API-Gateway JWT (RFC 7519 / RFC 8725) alg=none, Key-Confusion & JWKS-Pinning WAF Auditor",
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


@router.get("/network/jwt-rfc7519-alg-jwks-pin-sec", response_class=HTMLResponse)
async def page_fwv135d(request: Request) -> HTMLResponse:
    res = audit_jwt_rfc7519_alg_jwks_pin()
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


@router.get("/network/jwt-rfc7519-alg-jwks-pin-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv135d(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_jwt_rfc7519_alg_jwks_pin()))


@router.post("/api/v1/network/jwt-rfc7519-alg-jwks-pin-sec/audit")
async def api_audit_fwv135d(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_jwt_rfc7519_alg_jwks_pin(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

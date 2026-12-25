"""OAuth 2.0 Mutual-TLS (mTLS) Certificate-Bound Access Tokens (RFC 8705) API-Gateway WAF Auditor.

Enterprise firewall & perimeter security auditor for MMIT.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter(tags=["Firewall"])

COLS_OAUTH_MTLS_RFC8705_CERT_BOUND_SEC: list[tuple[str, str, str]] = [
    ("device", "Audited device hostname", "text"),
    ("vendor", "Firewall / proxy / router vendor", "text"),
    ("mgmt_ip", "RFC 5737 management or target IP", "text"),
    ("zone", "Security zone or peering context", "text"),
    ("mtls_client_cert_required", "Mutual-TLS client certificate required on high-value OAuth API routes", "bool"),
    ("cnf_x5t_s256_verified", "JWT cnf.x5t#S256 thumbprint matched against presented TLS client cert", "bool"),
    ("proxy_cert_header_stripped", "Untrusted client-supplied X-SSL-Client-Cert / X-Client-Cert headers stripped", "bool"),
    ("client_cert_revocation_checked", "Client certificate CRL/OCSP revocation enforced at API gateway", "bool"),
    ("mtls_binding_mismatch_siem", "RFC 8705 thumbprint mismatches & stolen-token replay attempts alerted to SIEM", "bool"),
    ("passed_controls", "Number of passed controls", "int"),
    ("total_controls", "Total controls evaluated", "int"),
    ("score", "Compliance score (0-100)", "int"),
    ("risk_level", "Risk classification (low/medium/high/critical)", "enum"),
    ("findings_count", "Number of open findings", "int"),
]


def demo_oauth_mtls_rfc8705_cert_bound_records() -> list[dict[str, Any]]:
    return [{'device': 'api-gw-01.example.com', 'vendor': 'Envoy', 'mgmt_ip': '192.0.2.221', 'zone': 'partner-api', 'mtls_client_cert_required': True, 'cnf_x5t_s256_verified': True, 'proxy_cert_header_stripped': True, 'client_cert_revocation_checked': True, 'mtls_binding_mismatch_siem': True}, {'device': 'legacy-gw-02.example.org', 'vendor': 'NGINX', 'mgmt_ip': '198.51.100.222', 'zone': 'b2b-dmz', 'mtls_client_cert_required': False, 'cnf_x5t_s256_verified': False, 'proxy_cert_header_stripped': False, 'client_cert_revocation_checked': False, 'mtls_binding_mismatch_siem': False}, {'device': 'adc-gw-03.example.net', 'vendor': 'F5 BIG-IP', 'mgmt_ip': '203.0.113.223', 'zone': 'openbanking', 'mtls_client_cert_required': True, 'cnf_x5t_s256_verified': True, 'proxy_cert_header_stripped': True, 'client_cert_revocation_checked': True, 'mtls_binding_mismatch_siem': True}, {'device': 'kong-gw-04.example.com', 'vendor': 'Kong', 'mgmt_ip': '192.0.2.224', 'zone': 'ext-api', 'mtls_client_cert_required': True, 'cnf_x5t_s256_verified': False, 'proxy_cert_header_stripped': True, 'client_cert_revocation_checked': False, 'mtls_binding_mismatch_siem': True}]


def _evaluate_record(rec: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    passed = 0
    if bool(rec.get("mtls_client_cert_required")):
        passed += 1
    else:
        findings.append({"control": "mtls_client_cert_required", "issue": "Bearer tokens without mTLS binding can be replayed from any host if stolen from logs or memory", "remediation": "Require TLS client certificates on sensitive partner, financial, and admin OAuth 2.0 APIs"})
    if bool(rec.get("cnf_x5t_s256_verified")):
        passed += 1
    else:
        findings.append({"control": "cnf_x5t_s256_verified", "issue": "Checking mTLS without matching the token cnf thumbprint allows one valid cert to replay another client's token", "remediation": "Verify JWT cnf.x5t#S256 against the SHA-256 thumbprint of the peer TLS certificate on every request"})
    if bool(rec.get("proxy_cert_header_stripped")):
        passed += 1
    else:
        findings.append({"control": "proxy_cert_header_stripped", "issue": "Forwarding client-injected certificate headers lets attackers forge mTLS identity behind reverse proxies", "remediation": "Strip all incoming client-certificate headers at the edge proxy before inserting verified TLS peer info"})
    if bool(rec.get("client_cert_revocation_checked")):
        passed += 1
    else:
        findings.append({"control": "client_cert_revocation_checked", "issue": "Accepting revoked client certificates keeps compromised machine identities alive until cert expiry", "remediation": "Enforce live OCSP/CRL revocation checking with short-lived client certs on mTLS API listeners"})
    if bool(rec.get("mtls_binding_mismatch_siem")):
        passed += 1
    else:
        findings.append({"control": "mtls_binding_mismatch_siem", "issue": "Silent 401s on thumbprint mismatch hide active stolen-token replay attacks", "remediation": "Log and alert every cnf.x5t#S256 mismatch and forged client-cert header attempt to SIEM"})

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


def audit_oauth_mtls_rfc8705_cert_bound(records: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    src = records if records else demo_oauth_mtls_rfc8705_cert_bound_records()
    items = [_evaluate_record(r) for r in src]
    avg_score = int(round(sum(i["score"] for i in items) / len(items))) if items else 100
    critical_count = sum(1 for i in items if i["risk_level"] == "critical")
    high_count = sum(1 for i in items if i["risk_level"] == "high")
    return {
        "suite": "FWV134B",
        "title": "OAuth 2.0 Mutual-TLS (mTLS) Certificate-Bound Access Tokens (RFC 8705) API-Gateway WAF Auditor",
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


@router.get("/network/oauth-mtls-rfc8705-cert-bound-sec", response_class=HTMLResponse)
async def page_fwv134b(request: Request) -> HTMLResponse:
    res = audit_oauth_mtls_rfc8705_cert_bound()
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


@router.get("/network/oauth-mtls-rfc8705-cert-bound-sec/export.md", response_class=PlainTextResponse)
async def export_md_fwv134b(request: Request) -> PlainTextResponse:
    return PlainTextResponse(content=_render_markdown(audit_oauth_mtls_rfc8705_cert_bound()))


@router.post("/api/v1/network/oauth-mtls-rfc8705-cert-bound-sec/audit")
async def api_audit_fwv134b(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    recs = body.get("records") if isinstance(body, dict) else None
    result = audit_oauth_mtls_rfc8705_cert_bound(recs if isinstance(recs, list) and recs else None)
    return JSONResponse(content=result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

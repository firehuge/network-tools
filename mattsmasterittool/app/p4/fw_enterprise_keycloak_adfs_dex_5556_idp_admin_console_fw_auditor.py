"""Enterprise Keycloak (/admin), ADFS & Dex (5556) Identity-Provider (IdP) Admin-Console Firewall Auditor.

Standard: NIST SP 800-63B / CISA Identity Hardening / OWASP AuthN / NIST SP 800-53 IA-2 / SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_KEYCLOAK_ADFS_DEX5556_IDP_ADMIN_FW_SEC = [
    ('device_name', 'Identity-plane firewall or edge WAF hostname', 'text'),
    ('keycloak_admin_metrics_blocked_from_wan', 'True when Keycloak /admin, /metrics, and /health are blocked on WAN', 'bool'),
    ('adfs_wap_extranet_lockout_enforced', 'True when ADFS is published only via WAP with Extranet Smart Lockout', 'bool'),
    ('dex_5557_grpc_isolated_mtls', 'True when Dex gRPC API 5557 is isolated internally with mTLS', 'bool'),
    ('idp_token_endpoint_spray_ratelimited', 'True when IdP login and token endpoints have edge password-spray rate limits', 'bool'),
    ('idp_admin_probes_and_sprays_logged', 'True when blocked IdP admin probes and spray bursts are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('keycloak_admin_metrics_blocked_from_wan', 'Keycloak /admin, /metrics & /health Endpoints Blocked on Public WAN Listeners', 25, 'Drop all public WAN requests to Keycloak /admin, /metrics, and /health paths at the edge WAF; serve admin only on internal PAW VRF.'),
    ('adfs_wap_extranet_lockout_enforced', 'ADFS Published Only via Hardened WAP with Extranet Smart Lockout & TLS 1.2+', 25, 'Never expose internal ADFS servers directly to WAN; publish solely through Web Application Proxy (WAP) with Extranet Smart Lockout.'),
    ('dex_5557_grpc_isolated_mtls', 'Dex OIDC gRPC Admin API (TCP 5557) Isolated from WAN with mTLS', 25, 'Restrict Dex gRPC API TCP 5557 strictly to cluster-internal identity controllers with mTLS; expose only HTTPS OIDC 5556.'),
    ('idp_token_endpoint_spray_ratelimited', 'IdP Login & OAuth Token Endpoints Protected by Edge Password-Spray Rate Limiting', 15, 'Enforce per-IP, per-ASN, and credential-stuffing bot rate limits on /token, /auth, and /adfs/ls endpoints at the edge WAF.'),
    ('idp_admin_probes_and_sprays_logged', 'Blocked IdP Admin Probes & Credential-Spray Bursts Logged to SOC SIEM', 10, 'Forward all blocked /admin requests and token-endpoint rate-limit triggers to SOC SIEM for identity-takeover alerting.'),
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
    res = {'device_name': str(item.get('device_name') or "unnamed-target.example.com")}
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
        raw_items = [{'device_name': 'waf-idp-edge-01.example.com', 'keycloak_admin_metrics_blocked_from_wan': True, 'adfs_wap_extranet_lockout_enforced': True, 'dex_5557_grpc_isolated_mtls': True, 'idp_token_endpoint_spray_ratelimited': True, 'idp_admin_probes_and_sprays_logged': True}, {'device_name': 'waf-legacy-sso-02.example.org', 'keycloak_admin_metrics_blocked_from_wan': False, 'adfs_wap_extranet_lockout_enforced': False, 'dex_5557_grpc_isolated_mtls': False, 'idp_token_endpoint_spray_ratelimited': False, 'idp_admin_probes_and_sprays_logged': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV153D',
        "title": 'Enterprise Keycloak (/admin), ADFS & Dex (5556) Identity-Provider (IdP) Admin-Console Firewall Auditor',
        "standard": 'NIST SP 800-63B / CISA Identity Hardening / OWASP AuthN / NIST SP 800-53 IA-2 / SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/keycloak-adfs-dex5556-idp-admin-fw-sec/audit")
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


@router.get("/network/keycloak-adfs-dex5556-idp-admin-fw-sec/report.md")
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
            f"| {item['device_name']} | {item['score']} | {item['grade']} | {item['risk_level']} | {len(item['findings'])} |"
        )
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown; charset=utf-8")


def register(app, T=None):
    app.include_router(router)

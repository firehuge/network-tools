"""Enterprise Apache Guacamole (4822/8080) & VMware Horizon UAG (8443) Browser-Jump Gateway Firewall Auditor.

Standard: NIST SP 800-207 Zero Trust / CISA Remote-Access Hardening / NIST SP 800-53 AC-17 / SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_GUACAMOLE4822_HORIZON8443_JUMP_VDI_FW_SEC = [
    ('device_name', 'DMZ or jump-gateway firewall hostname', 'text'),
    ('guacd_4822_loopback_or_internal_only', 'True when guacd TCP 4822 is blocked from WAN and campus zones', 'bool'),
    ('guacamole_web_8080_mfa_sso_gated', 'True when Guacamole web UI is published only via HTTPS MFA/SSO proxy', 'bool'),
    ('horizon_uag_8443_dmz_isolated', 'True when Horizon UAG admin 9443 is blocked on WAN and Blast 8443 is DMZ-segmented', 'bool'),
    ('jump_gw_backend_egress_least_privilege', 'True when jump gateways enforce least-privilege egress to approved target CIDRs', 'bool'),
    ('jump_gw_bruteforce_logged_siem', 'True when jump-gateway auth failures and 4822/9443 probes are logged to SIEM', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('guacd_4822_loopback_or_internal_only', 'Apache Guacamole Daemon (guacd TCP 4822) Blocked Across All Non-Web-Tier Subnets', 25, 'Never expose guacd TCP 4822 to WAN or campus zones; bind strictly to loopback or an isolated mTLS proxy-to-daemon link.'),
    ('guacamole_web_8080_mfa_sso_gated', 'Guacamole Web UI (8080) Published Only via HTTPS 443 Reverse Proxy with MFA/OIDC', 25, 'Block cleartext Guacamole TCP 8080 and enforce an edge HTTPS reverse proxy with FIDO2/OIDC MFA before authentication.'),
    ('horizon_uag_8443_dmz_isolated', 'VMware Horizon UAG Admin (9443) Blocked from WAN; Blast Extreme (8443) DMZ-Segmented', 25, 'Deny Horizon UAG admin TCP 9443 on external interfaces and restrict Blast Extreme 8443 strictly through hardened DMZ proxies.'),
    ('jump_gw_backend_egress_least_privilege', 'Jump Gateways Enforcing Least-Privilege Egress Only to Approved RDP/SSH Target CIDRs', 15, 'Restrict outbound firewall rules from Guacamole/Horizon gateways strictly to authorized target management subnets (no unrestricted internal routing).'),
    ('jump_gw_bruteforce_logged_siem', 'Jump-Gateway Auth Failures & Unauthorized Port 4822/9443 Probes Logged to SIEM', 10, 'Stream denied guacd/UAG-admin probes and gateway login brute-force bursts to SOC SIEM for remote-access intrusion alerts.'),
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
        raw_items = [{'device_name': 'fw-jump-dmz-01.example.com', 'guacd_4822_loopback_or_internal_only': True, 'guacamole_web_8080_mfa_sso_gated': True, 'horizon_uag_8443_dmz_isolated': True, 'jump_gw_backend_egress_least_privilege': True, 'jump_gw_bruteforce_logged_siem': True}, {'device_name': 'fw-legacy-jump-02.example.net', 'guacd_4822_loopback_or_internal_only': False, 'guacamole_web_8080_mfa_sso_gated': False, 'horizon_uag_8443_dmz_isolated': False, 'jump_gw_backend_egress_least_privilege': False, 'jump_gw_bruteforce_logged_siem': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV156C',
        "title": 'Enterprise Apache Guacamole (4822/8080) & VMware Horizon UAG (8443) Browser-Jump Gateway Firewall Auditor',
        "standard": 'NIST SP 800-207 Zero Trust / CISA Remote-Access Hardening / NIST SP 800-53 AC-17 / SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/guacamole4822-horizon8443-jump-vdi-fw-sec/audit")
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


@router.get("/network/guacamole4822-horizon8443-jump-vdi-fw-sec/report.md")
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

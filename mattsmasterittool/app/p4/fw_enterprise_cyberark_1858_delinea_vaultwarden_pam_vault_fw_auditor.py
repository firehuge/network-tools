"""Enterprise CyberArk Digital Vault (1858), Delinea Secret Server & Vaultwarden PAM-Vault Firewall Auditor.

Standard: CyberArk Vault Hardening / NIST SP 800-53 IA-5 / SC-7 / CIS Tier-0 PAM Isolation
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CYBERARK1858_DELINEA_VAULTWARDEN_PAM_VAULT_FW_SEC = [
    ('device_name', 'Tier-0 PAM-vault firewall hostname', 'text'),
    ('cyberark_vault_1858_component_only', 'True when CyberArk Vault TCP 1858 is restricted to PVWA/CPM/PSM/DR IPs', 'bool'),
    ('pam_vault_zero_wan_and_ad_isolation', 'True when credential vault subnets are non-AD with zero direct WAN access', 'bool'),
    ('delinea_vaultwarden_admin_blocked_wan', 'True when Delinea and Vaultwarden /admin endpoints are blocked on WAN', 'bool'),
    ('vault_backup_replication_encrypted_pinned', 'True when vault DR replication is pinned to explicit DR peer IPs', 'bool'),
    ('pam_vault_probes_critical_siem_alert', 'True when unauthorized Tier-0 vault port probes trigger critical SIEM alerts', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('cyberark_vault_1858_component_only', 'CyberArk Digital Vault TCP 1858 Restricted Strictly to Verified PVWA, CPM & PSM IPs', 25, 'Permit TCP 1858 to the CyberArk Digital Vault exclusively from hardened PVWA, CPM, PSM, and DR Vault IPs; block all user/app subnets.'),
    ('pam_vault_zero_wan_and_ad_isolation', 'Credential Vault Subnets Non-AD-Joined with Zero Direct Inbound/Outbound WAN Access', 25, 'Isolate Tier-0 credential vaults in a dedicated non-domain VRF with zero direct internet inbound or outbound routing.'),
    ('delinea_vaultwarden_admin_blocked_wan', 'Delinea Secret Server & Vaultwarden /admin Endpoints Blocked from Public WAN', 25, 'Block public WAN access to /admin and privileged API paths on Delinea and Vaultwarden; require internal PAW or MFA zero-trust proxy.'),
    ('vault_backup_replication_encrypted_pinned', 'Vault DR Replication & Encrypted Backup Egress Pinned Strictly to DR Vault Peer IPs', 15, 'Restrict vault DR replication and encrypted backup traffic strictly to explicit DR peer IPs with TLS/mTLS verification.'),
    ('pam_vault_probes_critical_siem_alert', 'Any Unauthorized Probe Toward Tier-0 Credential Vault Ports Triggers Critical SOC Alert', 10, 'Escalate any denied connection targeting TCP 1858 or credential-vault admin ports as a critical Tier-0 compromise alert in SOC SIEM.'),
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
        raw_items = [{'device_name': 'fw-tier0-vault-01.example.com', 'cyberark_vault_1858_component_only': True, 'pam_vault_zero_wan_and_ad_isolation': True, 'delinea_vaultwarden_admin_blocked_wan': True, 'vault_backup_replication_encrypted_pinned': True, 'pam_vault_probes_critical_siem_alert': True}, {'device_name': 'fw-legacy-vault-02.example.org', 'cyberark_vault_1858_component_only': False, 'pam_vault_zero_wan_and_ad_isolation': False, 'delinea_vaultwarden_admin_blocked_wan': False, 'vault_backup_replication_encrypted_pinned': False, 'pam_vault_probes_critical_siem_alert': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV156D',
        "title": 'Enterprise CyberArk Digital Vault (1858), Delinea Secret Server & Vaultwarden PAM-Vault Firewall Auditor',
        "standard": 'CyberArk Vault Hardening / NIST SP 800-53 IA-5 / SC-7 / CIS Tier-0 PAM Isolation',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/cyberark1858-delinea-vaultwarden-pam-vault-fw-sec/audit")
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


@router.get("/network/cyberark1858-delinea-vaultwarden-pam-vault-fw-sec/report.md")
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

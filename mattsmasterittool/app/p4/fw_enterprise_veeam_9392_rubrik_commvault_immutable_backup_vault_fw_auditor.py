"""Enterprise Veeam (9392/9419), Rubrik & Commvault Immutable Backup-Plane Firewall Auditor.

Standard: NIST SP 800-209 / CISA StopRansomware Backup Isolation / NIST SP 800-53 CP-9 / SC-7
"""
from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_VEEAM9392_RUBRIK_COMMVAULT_BACKUP_VAULT_FW_SEC = [
    ('device_name', 'Backup-vault or data-protection firewall hostname', 'text'),
    ('veeam_9392_9419_vault_isolated', 'True when Veeam 9392/9419/6162 are isolated from production AD and campus VLANs', 'bool'),
    ('backup_vault_pull_only_airgap', 'True when backup vault enforces pull-only replication and drops inbound SMB/SSH/WinRM', 'bool'),
    ('rubrik_commvault_mgmt_mfa_paw_only', 'True when Rubrik and Commvault consoles are restricted to dedicated backup VRF', 'bool'),
    ('backup_repo_wan_egress_locked', 'True when backup repositories block WAN egress except pinned immutable Object-Lock', 'bool'),
    ('backup_plane_probes_critical_alert', 'True when unauthorized backup-plane probes trigger critical SIEM alerts', 'bool'),
    ('score', 'Compliance score from 0 to 100', 'int'),
    ('grade', 'Letter grade A through F', 'text'),
    ('risk_level', 'Calculated risk level (low, medium, high, critical)', 'text'),
    ('findings', 'List of remediation findings for failing controls', 'list'),
]

CHECKS = [
    ('veeam_9392_9419_vault_isolated', 'Veeam Console/REST (9392/9419) & Transport (6162) Isolated from Production AD/Campus VLANs', 25, 'Block Veeam 9392, 9419, and 6162 from production AD and user zones; permit access solely from dedicated non-domain backup PAWs.'),
    ('backup_vault_pull_only_airgap', 'Immutable Backup Vault Enforces Pull-Only Replication & Zero Inbound SMB/SSH/WinRM', 25, 'Configure the backup vault firewall to drop all inbound SMB 445, SSH 22, RDP 3389, and WinRM 5985/5986 from production networks.'),
    ('rubrik_commvault_mgmt_mfa_paw_only', 'Rubrik CDM & Commvault CommServe Management Consoles Restricted to Dedicated Backup VRF', 25, 'Isolate Rubrik and Commvault management interfaces on a non-AD backup VRF reachable only via MFA-authenticated backup PAWs.'),
    ('backup_repo_wan_egress_locked', 'Backup Repositories Blocked from Arbitrary WAN Egress Except Signed Cloud Object-Lock', 15, 'Deny general internet egress from backup servers; allow only TLS 443 to pinned immutable S3/Blob Object-Lock endpoints.'),
    ('backup_plane_probes_critical_alert', 'Any Unauthorized Probe to Backup-Vault Ports Triggers Critical Ransomware-Prep SIEM Alert', 10, 'Send immediate critical SOC alerts whenever production or workstation IPs probe backup-vault management or transport ports.'),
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
        raw_items = [{'device_name': 'fw-backup-vault-01.example.com', 'veeam_9392_9419_vault_isolated': True, 'backup_vault_pull_only_airgap': True, 'rubrik_commvault_mgmt_mfa_paw_only': True, 'backup_repo_wan_egress_locked': True, 'backup_plane_probes_critical_alert': True}, {'device_name': 'fw-legacy-bkp-02.example.org', 'veeam_9392_9419_vault_isolated': False, 'backup_vault_pull_only_airgap': False, 'rubrik_commvault_mgmt_mfa_paw_only': False, 'backup_repo_wan_egress_locked': False, 'backup_plane_probes_critical_alert': False}]
    results = [audit_target(x if isinstance(x, dict) else {}) for x in raw_items]
    avg_score = round(sum(r["score"] for r in results) / max(len(results), 1))
    grade, risk = _grade(avg_score)
    return {
        "suite": 'FWV154B',
        "title": 'Enterprise Veeam (9392/9419), Rubrik & Commvault Immutable Backup-Plane Firewall Auditor',
        "standard": 'NIST SP 800-209 / CISA StopRansomware Backup Isolation / NIST SP 800-53 CP-9 / SC-7',
        "count": len(results),
        "average_score": avg_score,
        "grade": grade,
        "risk_level": risk,
        "items": results,
    }


@router.post("/api/v1/network/veeam9392-rubrik-commvault-backup-vault-fw-sec/audit")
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


@router.get("/network/veeam9392-rubrik-commvault-backup-vault-fw-sec/report.md")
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

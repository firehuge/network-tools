"""Immutable Backup & Ransomware Cyber-Vault Network Air-Gap Auditor.

Evaluates Veeam/Rubrik/Cohesity/Cyber-Recovery vaults for pull-only replication,
zero inbound SMB/SSH/RDP from production LAN, non-AD isolated identity plane,
timed air-gap firewall port scheduling, and quarterly isolated restore drills.
Aligned with NIST SP 800-53 CP-9, CISA Ransomware Guide, and CIS v8 11.4.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BACKUP_VAULT = [
    ("vault_name", "Immutable backup cyber-vault name", "text"),
    ("backup_platform", "Backup/vault platform vendor", "text"),
    ("pull_only_replication", "Vault initiates pull-only replication (zero prod-initiated push)", "bool"),
    ("inbound_prod_mgmt_denied", "Inbound SMB/SSH/RDP/HTTPS from production LAN denied", "bool"),
    ("non_ad_isolated_auth", "Vault uses non-AD hardware MFA identity plane", "bool"),
    ("timed_airgap_schedule", "Firewall enforces timed air-gap replication window", "bool"),
    ("restore_drill_days_ago", "Days since last isolated clean-room restore drill (<=90d)", "int"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified backup cyber-vault findings", "text"),
]

_DEMO_VAULTS = [
    {
        "vault_name": "cyber-vault-immutable-ash",
        "backup_platform": "Rubrik / Veeam Hardened Repo",
        "pull_only_replication": True,
        "inbound_prod_mgmt_denied": True,
        "non_ad_isolated_auth": True,
        "timed_airgap_schedule": True,
        "restore_drill_days_ago": 35,
    },
    {
        "vault_name": "legacy-nas-backup-smb",
        "backup_platform": "Domain-Joined SMB NAS",
        "pull_only_replication": False,
        "inbound_prod_mgmt_denied": False,
        "non_ad_isolated_auth": False,
        "timed_airgap_schedule": False,
        "restore_drill_days_ago": 310,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_backup_airgap_vault(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_VAULTS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("pull_only_replication", False):
            risk += 25
            notes.append("Production pushes directly to backup vault (switch to vault-initiated pull)")
        if not item.get("inbound_prod_mgmt_denied", False):
            risk += 25
            notes.append("Production LAN can reach backup management/SMB ports (ransomware wipe risk)")
        if not item.get("non_ad_isolated_auth", False):
            risk += 25
            notes.append("Backup vault joined to production AD domain (credential blast-radius risk)")
        if not item.get("timed_airgap_schedule", False):
            risk += 10
            notes.append("No timed firewall air-gap replication window enforced")
        drill = int(item.get("restore_drill_days_ago", 999))
        if drill > 90:
            risk += 15
            notes.append(f"Isolated clean-room restore drill overdue ({drill}d > 90d)")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "vault_name": str(item.get("vault_name", "unknown")),
            "backup_platform": str(item.get("backup_platform", "unknown")),
            "pull_only_replication": bool(item.get("pull_only_replication", False)),
            "inbound_prod_mgmt_denied": bool(item.get("inbound_prod_mgmt_denied", False)),
            "non_ad_isolated_auth": bool(item.get("non_ad_isolated_auth", False)),
            "timed_airgap_schedule": bool(item.get("timed_airgap_schedule", False)),
            "restore_drill_days_ago": drill,
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_backup_immutable_airgap_network_vault_auditor",
        "standards": ["NIST SP 800-53 CP-9", "CISA Ransomware Guide", "CIS v8 11.4"],
        "total_vaults": len(results),
        "critical_vaults": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Immutable Backup & Ransomware Cyber-Vault Air-Gap Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Vaults Audited:** {report['total_vaults']} ({report['critical_vaults']} critical)",
        "",
        "| Vault | Platform | Pull-Only | No Prod Mgmt | Non-AD Auth | Air-Gap Sched | Drill (d) | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | ---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['vault_name']} | {r['backup_platform']} | "
            f"{'Yes' if r['pull_only_replication'] else 'No'} | "
            f"{'Yes' if r['inbound_prod_mgmt_denied'] else 'No'} | "
            f"{'Yes' if r['non_ad_isolated_auth'] else 'No'} | "
            f"{'Yes' if r['timed_airgap_schedule'] else 'No'} | {r['restore_drill_days_ago']} | "
            f"{r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/backup-airgap-vault-isolation/audit")
async def api_audit_backup_vault(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_backup_airgap_vault(body.get("items"))


@router.post("/network/backup-airgap-vault-isolation.md", response_class=PlainTextResponse)
async def md_audit_backup_vault(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_backup_airgap_vault(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

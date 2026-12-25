"""Enterprise Network Config Backup (Oxidized / RANCID) Encrypted & Immutable DR Auditor.

Evaluates network device config backup pipelines for daily automated encrypted
backups covering 100% of firewalls, routers, switches & ADCs, stripped/vaulted
secrets (zero plaintext PSKs/SNMP keys in Git), immutable off-site air-gapped
copies, quarterly bare-metal restore DR drills, and SIEM backup-failure alerts.
Aligned with NIST SP 800-53 CP-9 / CM-3 & CISA Ransomware Recovery Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NET_CFG_DR = [
    ("net_backup_domain", "Enterprise network config backup domain (Firewalls, Core Routers, Switches, ADCs)", "text"),
    ("backup_platform_stack", "Backup Stack (Oxidized/RANCID + S3 Object-Lock Immutable + KMS AES-256 + NetBox)", "text"),
    ("daily_100pct_fleet_coverage", "Automated daily config backups cover 100% of NetBox/CMDB firewalls, routers & switches", "bool"),
    ("encrypted_secrets_scrubbed", "Backups encrypted at rest (AES-256/KMS) with zero plaintext PSKs or SNMP keys in Git", "bool"),
    ("immutable_airgapped_offsite_copy", "WORM / Object-Lock immutable off-site backup copy isolated from AD/production credentials", "bool"),
    ("quarterly_restore_drills_passed", "Quarterly bare-metal firewall/switch config-restore DR drills verified within RTO", "bool"),
    ("backup_fail_secret_leak_siem", "Missed device backups, diff anomalies and secret-scanner hits alert NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network config backup & immutable DR recovery findings", "text"),
]

_DEMO_CFG_DR = [
    {
        "net_backup_domain": "prod-oxidized-s3-objectlock-kms-dr",
        "backup_platform_stack": "Oxidized + KMS AES-256 + S3 Object-Lock WORM (100% Fleet + Quarterly Restore Drills)",
        "daily_100pct_fleet_coverage": True,
        "encrypted_secrets_scrubbed": True,
        "immutable_airgapped_offsite_copy": True,
        "quarterly_restore_drills_passed": True,
        "backup_fail_secret_leak_siem": True,
    },
    {
        "net_backup_domain": "legacy-tftp-share-ad-joined-stale",
        "backup_platform_stack": "Ad-Hoc TFTP/SMB Share (60% Coverage / Plaintext PSKs / No Immutable Copy / Untested)",
        "daily_100pct_fleet_coverage": False,
        "encrypted_secrets_scrubbed": False,
        "immutable_airgapped_offsite_copy": False,
        "quarterly_restore_drills_passed": False,
        "backup_fail_secret_leak_siem": False,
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


def audit_net_config_backup_immutable_dr(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CFG_DR
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("immutable_airgapped_offsite_copy", False):
            risk += 30
            notes.append("No immutable/air-gapped backup copy lets ransomware wipe all network configs before wiping gear")
        if not item.get("encrypted_secrets_scrubbed", False):
            risk += 25
            notes.append("Unencrypted config backups with plaintext PSKs/SNMP strings become a crown-jewel attacker lootbox")
        if not item.get("daily_100pct_fleet_coverage", False):
            risk += 20
            notes.append("Incomplete backup coverage leaves critical firewalls/switches unrecoverable after hardware failure")
        if not item.get("quarterly_restore_drills_passed", False):
            risk += 15
            notes.append("Untested config restores frequently fail due to missing certs, licenses or master-key mismatches")
        if not item.get("backup_fail_secret_leak_siem", False):
            risk += 10
            notes.append("Silent backup job failures and secret-leak hits not alerted in NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "net_backup_domain": str(item.get("net_backup_domain", "unknown")),
            "backup_platform_stack": str(item.get("backup_platform_stack", "unknown")),
            "daily_100pct_fleet_coverage": bool(item.get("daily_100pct_fleet_coverage", False)),
            "encrypted_secrets_scrubbed": bool(item.get("encrypted_secrets_scrubbed", False)),
            "immutable_airgapped_offsite_copy": bool(item.get("immutable_airgapped_offsite_copy", False)),
            "quarterly_restore_drills_passed": bool(item.get("quarterly_restore_drills_passed", False)),
            "backup_fail_secret_leak_siem": bool(item.get("backup_fail_secret_leak_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_config_backup_oxidized_rancid_immutable_dr_auditor",
        "standards": ["NIST SP 800-53 CP-9/CM-3", "CISA Ransomware Recovery Guidance"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Config Backup (Oxidized / RANCID) Encrypted & Immutable DR Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Backup Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Backup Domain | Stack | 100% Fleet | Enc/Scrub | Immutable | DR Drills | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['net_backup_domain']} | {r['backup_platform_stack']} | "
            f"{'Yes' if r['daily_100pct_fleet_coverage'] else 'No'} | "
            f"{'Yes' if r['encrypted_secrets_scrubbed'] else 'No'} | "
            f"{'Yes' if r['immutable_airgapped_offsite_copy'] else 'No'} | "
            f"{'Yes' if r['quarterly_restore_drills_passed'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-config-backup-immutable-dr/audit")
async def api_audit_net_cfg_dr(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_config_backup_immutable_dr(body.get("items"))


@router.post("/network/net-config-backup-immutable-dr.md", response_class=PlainTextResponse)
async def md_audit_net_cfg_dr(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_config_backup_immutable_dr(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

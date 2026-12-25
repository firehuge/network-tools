"""Enterprise Network Device Config Backup, Encrypted Vault & Drift-Detection Auditor.

Evaluates automated network backup & drift platforms (Oxidized, Panorama,
FortiManager, NetBox, Ansible) for 100% daily config backup coverage, encrypted
immutable off-box vaulting, real-time unauthorized drift alerting vs golden
STIG baselines, pre-change diff approval, and SIEM config-change logging.
Aligned with NIST SP 800-53 CM-2/CM-3/CP-9 and CIS Controls v8 (4.1 / 11.2).
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NET_DRIFT = [
    ("fleet_scope", "Network device fleet or site config-management scope", "text"),
    ("backup_platform", "Platform (Oxidized + Encrypted Git, Panorama, FortiManager, NetBox)", "text"),
    ("daily_backup_100pct_fleet", "Automated daily running-config backups succeed across 100% of firewalls/switches", "bool"),
    ("encrypted_immutable_vault", "Backups stored encrypted-at-rest with immutable retention (no plaintext TFTP/SMB)", "bool"),
    ("realtime_stig_drift_alerts", "Real-time drift alerts fire when running config diverges from golden STIG baseline", "bool"),
    ("change_ticket_diff_gate", "Production config commits require peer-reviewed diff and linked change ticket", "bool"),
    ("config_diffs_streamed_siem", "Every network config commit, diff and backup failure streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified network config backup & golden-baseline drift findings", "text"),
]

_DEMO_DRIFT = [
    {
        "fleet_scope": "global-fw-router-switch-fleet",
        "backup_platform": "Panorama + FortiManager + Oxidized Encrypted Vault",
        "daily_backup_100pct_fleet": True,
        "encrypted_immutable_vault": True,
        "realtime_stig_drift_alerts": True,
        "change_ticket_diff_gate": True,
        "config_diffs_streamed_siem": True,
    },
    {
        "fleet_scope": "unmanaged-branch-tftp-backups",
        "backup_platform": "Manual Ad-Hoc TFTP Copy (No Drift Detection)",
        "daily_backup_100pct_fleet": False,
        "encrypted_immutable_vault": False,
        "realtime_stig_drift_alerts": False,
        "change_ticket_diff_gate": False,
        "config_diffs_streamed_siem": False,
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


def audit_net_config_backup_drift(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DRIFT
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("daily_backup_100pct_fleet", False):
            risk += 25
            notes.append("Incomplete automated config backups risk unrecoverable outage after hardware failure")
        if not item.get("encrypted_immutable_vault", False):
            risk += 25
            notes.append("Device configs containing hashes/keys stored unencrypted or without immutability")
        if not item.get("realtime_stig_drift_alerts", False):
            risk += 20
            notes.append("No real-time drift detection against golden STIG/CIS security baselines")
        if not item.get("change_ticket_diff_gate", False):
            risk += 15
            notes.append("Unreviewed direct CLI changes bypass peer-review diff and change control")
        if not item.get("config_diffs_streamed_siem", False):
            risk += 15
            notes.append("Config diffs and backup failures not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "fleet_scope": str(item.get("fleet_scope", "unknown")),
            "backup_platform": str(item.get("backup_platform", "unknown")),
            "daily_backup_100pct_fleet": bool(item.get("daily_backup_100pct_fleet", False)),
            "encrypted_immutable_vault": bool(item.get("encrypted_immutable_vault", False)),
            "realtime_stig_drift_alerts": bool(item.get("realtime_stig_drift_alerts", False)),
            "change_ticket_diff_gate": bool(item.get("change_ticket_diff_gate", False)),
            "config_diffs_streamed_siem": bool(item.get("config_diffs_streamed_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_config_backup_drift_golden_baseline_auditor",
        "standards": ["NIST SP 800-53 CM-2/CM-3/CP-9", "CIS Controls v8 (4.1, 11.2)"],
        "total_fleets": len(results),
        "critical_fleets": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Device Config Backup, Encrypted Vault & Drift-Detection Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Fleets Audited:** {report['total_fleets']} ({report['critical_fleets']} critical)",
        "",
        "| Fleet | Platform | Daily 100% | Enc Vault | STIG Drift | Diff Gate | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['fleet_scope']} | {r['backup_platform']} | "
            f"{'Yes' if r['daily_backup_100pct_fleet'] else 'No'} | "
            f"{'Yes' if r['encrypted_immutable_vault'] else 'No'} | "
            f"{'Yes' if r['realtime_stig_drift_alerts'] else 'No'} | "
            f"{'Yes' if r['change_ticket_diff_gate'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-config-backup-drift-baseline/audit")
async def api_audit_net_drift(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_config_backup_drift(body.get("items"))


@router.post("/network/net-config-backup-drift-baseline.md", response_class=PlainTextResponse)
async def md_audit_net_drift(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_config_backup_drift(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

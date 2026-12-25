"""Enterprise Firewall HA State-Sync, Split-Brain & Zero-Drop Failover Auditor.

Evaluates perimeter & core firewall HA pairs (PAN-OS HA1/HA2, FortiGate FGCP,
Check Point ClusterXL, F5 Sync-Failover) for encrypted dedicated HA control &
session-state sync links with backup heartbeat, quarterly live failover tests,
100% OS/content-pack/config-hash parity across peers, physical power/uplink
diversity, and SIEM HA-failover/sync-loss alerting.
Aligned with NIST SP 800-53 CP-10/SC-5 & ISO 22301 Resilience.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_FW_HA = [
    ("fw_ha_cluster_name", "Enterprise perimeter or core firewall HA active/passive cluster", "text"),
    ("fw_ha_platform_stack", "HA Stack (PAN-OS HA1/HA2, FortiGate FGCP, Check Point ClusterXL, F5 HA)", "text"),
    ("encrypted_ha_sync_backup_hb", "Dedicated encrypted HA control & session-state sync links plus backup heartbeat active", "bool"),
    ("os_content_config_hash_parity", "Active & passive peers maintain 100% OS version, threat-content & running-config parity", "bool"),
    ("quarterly_live_failover_tested", "Sub-second stateful failover verified quarterly via controlled live failover drills", "bool"),
    ("dual_power_uplink_switch_div", "Dual PDUs, diverse upstream switches & link-monitoring prevent single points of failure", "bool"),
    ("ha_failover_splitbrain_siem", "HA state transitions, config-sync drift & split-brain alerts page NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified firewall HA state-sync, split-brain & failover resilience findings", "text"),
]

_DEMO_FW_HA = [
    {
        "fw_ha_cluster_name": "prod-dc1-panos-5430-ha-pair",
        "fw_ha_platform_stack": "PAN-OS PA-5430 Active/Passive (Encrypted HA1/HA2 + Backup HB + 100% Parity + Qtr Drill)",
        "encrypted_ha_sync_backup_hb": True,
        "os_content_config_hash_parity": True,
        "quarterly_live_failover_tested": True,
        "dual_power_uplink_switch_div": True,
        "ha_failover_splitbrain_siem": True,
    },
    {
        "fw_ha_cluster_name": "legacy-untested-ha-out-of-sync",
        "fw_ha_platform_stack": "Perimeter HA Pair (No Backup Heartbeat / Config Out-of-Sync / Never Failover-Tested)",
        "encrypted_ha_sync_backup_hb": False,
        "os_content_config_hash_parity": False,
        "quarterly_live_failover_tested": False,
        "dual_power_uplink_switch_div": False,
        "ha_failover_splitbrain_siem": False,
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


def audit_fw_ha_statesync_splitbrain_failover(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_FW_HA
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("encrypted_ha_sync_backup_hb", False):
            risk += 30
            notes.append("Single unencrypted HA link without backup heartbeat risks split-brain active/active outage")
        if not item.get("os_content_config_hash_parity", False):
            risk += 25
            notes.append("Out-of-sync passive peer silently drops sessions or enforces stale firewall policies on failover")
        if not item.get("quarterly_live_failover_tested", False):
            risk += 20
            notes.append("Untested HA pairs frequently hide broken standby transceivers or mismatched BGP timers until an outage")
        if not item.get("dual_power_uplink_switch_div", False):
            risk += 15
            notes.append("Shared upstream switch or PDU turns an HA firewall pair into a single point of failure")
        if not item.get("ha_failover_splitbrain_siem", False):
            risk += 10
            notes.append("Silent HA failover events and config-sync errors not alerted in NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "fw_ha_cluster_name": str(item.get("fw_ha_cluster_name", "unknown")),
            "fw_ha_platform_stack": str(item.get("fw_ha_platform_stack", "unknown")),
            "encrypted_ha_sync_backup_hb": bool(item.get("encrypted_ha_sync_backup_hb", False)),
            "os_content_config_hash_parity": bool(item.get("os_content_config_hash_parity", False)),
            "quarterly_live_failover_tested": bool(item.get("quarterly_live_failover_tested", False)),
            "dual_power_uplink_switch_div": bool(item.get("dual_power_uplink_switch_div", False)),
            "ha_failover_splitbrain_siem": bool(item.get("ha_failover_splitbrain_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_perimeter_firewall_ha_state_sync_active_passive_failover_auditor",
        "standards": ["NIST SP 800-53 CP-10/SC-5", "ISO 22301 Resilience"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Firewall HA State-Sync, Split-Brain & Failover Resilience Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **HA Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| HA Cluster | Stack | Enc HA+HB | Parity | Qtr Drill | Diverse | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['fw_ha_cluster_name']} | {r['fw_ha_platform_stack']} | "
            f"{'Yes' if r['encrypted_ha_sync_backup_hb'] else 'No'} | "
            f"{'Yes' if r['os_content_config_hash_parity'] else 'No'} | "
            f"{'Yes' if r['quarterly_live_failover_tested'] else 'No'} | "
            f"{'Yes' if r['dual_power_uplink_switch_div'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/fw-ha-statesync-splitbrain-failover-sec/audit")
async def api_audit_fw_ha(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_fw_ha_statesync_splitbrain_failover(body.get("items"))


@router.post("/network/fw-ha-statesync-splitbrain-failover-sec.md", response_class=PlainTextResponse)
async def md_audit_fw_ha(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_fw_ha_statesync_splitbrain_failover(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

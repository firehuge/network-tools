"""Enterprise Firewall HA Cluster Stateful-Failover, Split-Brain & Parity Auditor.

Evaluates HA firewall clusters (Palo Alto Active/Passive, FortiGate FGCP,
F5 BIG-IP DSC, pfSense CARP) for dedicated encrypted HA control/session-sync
links, identical OS & threat-content parity, link/path-monitoring failover
triggers, quarterly tested failover drills, and SIEM HA-state alerting.
Aligned with NIST SP 800-53 CP-10 / SC-5 and CIS Controls v8 (12.2).
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_FW_HA = [
    ("ha_cluster", "Firewall HA cluster or active/passive pair name", "text"),
    ("ha_vendor", "Vendor (PAN-OS HA, FortiGate FGCP, F5 DSC, pfSense CARP)", "text"),
    ("dedicated_encrypted_ha_links", "Dedicated HA control & stateful session-sync links encrypted (with backup path)", "bool"),
    ("firmware_content_parity_100", "Primary & passive nodes run identical OS, IPS/AV content & cert bundles", "bool"),
    ("link_path_monitor_no_blackhole", "Link & upstream path monitoring enabled to prevent silent split-brain blackholes", "bool"),
    ("failover_drill_tested_90d", "Live stateful HA failover drill executed & verified within last 90 days", "bool"),
    ("ha_state_flaps_siem", "HA failover events, sync-link drops and config-out-of-sync alerts sent to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified firewall HA cluster & stateful-failover findings", "text"),
]

_DEMO_HA = [
    {
        "ha_cluster": "dc-edge-pa440-ha-pair-01",
        "ha_vendor": "Palo Alto PAN-OS 11.1 Active/Passive (Encrypted HA1/HA2)",
        "dedicated_encrypted_ha_links": True,
        "firmware_content_parity_100": True,
        "link_path_monitor_no_blackhole": True,
        "failover_drill_tested_90d": True,
        "ha_state_flaps_siem": True,
    },
    {
        "ha_cluster": "branch-untested-ha-mismatch",
        "ha_vendor": "Mismatched Firmware HA Pair (No Path Monitor / Unencrypted Sync)",
        "dedicated_encrypted_ha_links": False,
        "firmware_content_parity_100": False,
        "link_path_monitor_no_blackhole": False,
        "failover_drill_tested_90d": False,
        "ha_state_flaps_siem": False,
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


def audit_fw_ha_stateful_failover(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_HA
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("firmware_content_parity_100", False):
            risk += 25
            notes.append("HA peer OS/content mismatch risks failed session sync or crash on failover")
        if not item.get("dedicated_encrypted_ha_links", False):
            risk += 25
            notes.append("HA control/session-sync links unencrypted or lack backup heartbeat (split-brain risk)")
        if not item.get("link_path_monitor_no_blackhole", False):
            risk += 20
            notes.append("Missing upstream path/link monitoring can trap traffic on a blackholed primary")
        if not item.get("failover_drill_tested_90d", False):
            risk += 15
            notes.append("HA failover not live-tested in 90 days (unverified DR readiness)")
        if not item.get("ha_state_flaps_siem", False):
            risk += 15
            notes.append("HA failover and sync-error alerts not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ha_cluster": str(item.get("ha_cluster", "unknown")),
            "ha_vendor": str(item.get("ha_vendor", "unknown")),
            "dedicated_encrypted_ha_links": bool(item.get("dedicated_encrypted_ha_links", False)),
            "firmware_content_parity_100": bool(item.get("firmware_content_parity_100", False)),
            "link_path_monitor_no_blackhole": bool(item.get("link_path_monitor_no_blackhole", False)),
            "failover_drill_tested_90d": bool(item.get("failover_drill_tested_90d", False)),
            "ha_state_flaps_siem": bool(item.get("ha_state_flaps_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_firewall_ha_cluster_stateful_failover_splitbrain_auditor",
        "standards": ["NIST SP 800-53 CP-10/SC-5", "CIS Controls v8 (12.2)"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Firewall HA Cluster Stateful-Failover, Split-Brain & Parity Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **HA Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| HA Cluster | Vendor | Enc HA Links | Parity | Path Mon | 90d Drill | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ha_cluster']} | {r['ha_vendor']} | "
            f"{'Yes' if r['dedicated_encrypted_ha_links'] else 'No'} | "
            f"{'Yes' if r['firmware_content_parity_100'] else 'No'} | "
            f"{'Yes' if r['link_path_monitor_no_blackhole'] else 'No'} | "
            f"{'Yes' if r['failover_drill_tested_90d'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/fw-ha-stateful-failover-parity/audit")
async def api_audit_fw_ha(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_fw_ha_stateful_failover(body.get("items"))


@router.post("/network/fw-ha-stateful-failover-parity.md", response_class=PlainTextResponse)
async def md_audit_fw_ha(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_fw_ha_stateful_failover(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

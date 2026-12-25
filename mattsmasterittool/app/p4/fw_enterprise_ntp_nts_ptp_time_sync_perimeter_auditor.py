"""Enterprise Stratum-1 NTP / NTS (RFC 8915) & PTPv2 Time-Sync Perimeter Auditor.

Evaluates corporate time-sync infrastructure for RFC 8915 Network Time Security
(NTS) or authenticated NTP, disabled NTP amplification (mode 6/7 / monlist),
redundant internal Stratum-1 GNSS/atomic clocks with blocked direct UDP/123
egress, isolated PTPv2 VLANs, and SIEM clock-skew/spoofing alerts.
Aligned with NIST SP 800-53 AU-8, RFC 8915 (NTS), and PCI-DSS v4.0.1.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NTS_PTP = [
    ("time_domain", "Enterprise NTP / NTS / PTPv2 time-sync domain", "text"),
    ("time_stack", "Stack (Chrony NTS, Meinberg GNSS Stratum-1, Cisco PTPv2, Windows AD Time)", "text"),
    ("nts_or_auth_enforced", "Time clients enforce RFC 8915 NTS or authenticated symmetric-key NTP", "bool"),
    ("ntp_amplification_disabled", "Mode 6/7 control queries and monlist disabled; UDP/123 blocked from internet", "bool"),
    ("direct_ext_udp123_blocked", "Firewall blocks endpoints from syncing directly to arbitrary internet NTP", "bool"),
    ("stratum1_redundant_ptp_iso", "Redundant Stratum-1/2 clocks with dedicated isolated VLAN for PTPv2", "bool"),
    ("clock_skew_alerts_siem", "Clock-drift >100ms, GNSS spoofing and NTS auth failures alerted in SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NTP / NTS / PTPv2 time-sync security findings", "text"),
]

_DEMO_NTS = [
    {
        "time_domain": "prod-global-stratum1-nts-gnss",
        "time_stack": "Meinberg GNSS Stratum-1 + Chrony RFC 8915 NTS",
        "nts_or_auth_enforced": True,
        "ntp_amplification_disabled": True,
        "direct_ext_udp123_blocked": True,
        "stratum1_redundant_ptp_iso": True,
        "clock_skew_alerts_siem": True,
    },
    {
        "time_domain": "legacy-unauth-public-pool-ntp",
        "time_stack": "Unauthenticated ntpd Syncing Direct to Public Pool",
        "nts_or_auth_enforced": False,
        "ntp_amplification_disabled": False,
        "direct_ext_udp123_blocked": False,
        "stratum1_redundant_ptp_iso": False,
        "clock_skew_alerts_siem": False,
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


def audit_ntp_nts_ptp_perimeter(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NTS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("nts_or_auth_enforced", False):
            risk += 25
            notes.append("NTP sync is unauthenticated (Kerberos/TLS/log-tamper time-shift risk)")
        if not item.get("ntp_amplification_disabled", False):
            risk += 25
            notes.append("NTP mode 6/7 queries or public UDP/123 exposure permits DDoS amplification")
        if not item.get("direct_ext_udp123_blocked", False):
            risk += 20
            notes.append("Internal hosts can bypass corporate time servers via direct internet UDP/123")
        if not item.get("stratum1_redundant_ptp_iso", False):
            risk += 15
            notes.append("Single non-redundant clock source or unisolated PTPv2 timing traffic")
        if not item.get("clock_skew_alerts_siem", False):
            risk += 15
            notes.append("Clock-drift and GNSS/NTS tampering anomalies not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "time_domain": str(item.get("time_domain", "unknown")),
            "time_stack": str(item.get("time_stack", "unknown")),
            "nts_or_auth_enforced": bool(item.get("nts_or_auth_enforced", False)),
            "ntp_amplification_disabled": bool(item.get("ntp_amplification_disabled", False)),
            "direct_ext_udp123_blocked": bool(item.get("direct_ext_udp123_blocked", False)),
            "stratum1_redundant_ptp_iso": bool(item.get("stratum1_redundant_ptp_iso", False)),
            "clock_skew_alerts_siem": bool(item.get("clock_skew_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ntp_nts_ptp_time_sync_perimeter_auditor",
        "standards": ["NIST SP 800-53 AU-8", "RFC 8915 (NTS)", "PCI-DSS v4.0.1"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Stratum-1 NTP / NTS (RFC 8915) & PTPv2 Time-Sync Perimeter Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Time Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Domain | Stack | NTS/Auth | No Amp | Block Ext123 | HA/PTP Iso | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['time_domain']} | {r['time_stack']} | "
            f"{'Yes' if r['nts_or_auth_enforced'] else 'No'} | "
            f"{'Yes' if r['ntp_amplification_disabled'] else 'No'} | "
            f"{'Yes' if r['direct_ext_udp123_blocked'] else 'No'} | "
            f"{'Yes' if r['stratum1_redundant_ptp_iso'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ntp-nts-ptpv2-time-sync-perimeter/audit")
async def api_audit_nts_ptp(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ntp_nts_ptp_perimeter(body.get("items"))


@router.post("/network/ntp-nts-ptpv2-time-sync-perimeter.md", response_class=PlainTextResponse)
async def md_audit_nts_ptp(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ntp_nts_ptp_perimeter(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

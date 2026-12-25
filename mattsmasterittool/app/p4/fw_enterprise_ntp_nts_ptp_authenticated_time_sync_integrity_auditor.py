"""Enterprise Authenticated NTP / NTS / PTP Time-Sync Integrity & Drift Auditor.

Evaluates enterprise time infrastructure (GPS/GNSS Stratum-1, Chrony NTS,
Meinberg PTP, PAN-OS/Cisco NTP) for authenticated NTP (NTS or SHA-256 keys),
redundant local Stratum-1/2 sources with GNSS-spoof protection, sub-50ms drift
across firewalls/AD/SIEM, blocked UDP/123 amplification, and SIEM skew alerts.
Aligned with NIST SP 800-53 AU-8, RFC 8915 (NTS), and PCI-DSS v4.0.1 Req 10.6.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NTP_NTS = [
    ("time_domain", "Enterprise NTP/NTS/PTP time hierarchy or data-center clock domain", "text"),
    ("time_stack", "Time Stack (Meinberg GNSS Stratum-1, Chrony NTS, Cisco/PAN-OS Auth NTP)", "text"),
    ("nts_or_sha256_auth_enforced", "Time sync enforces Network Time Security (NTS) or SHA-256 symmetric auth", "bool"),
    ("redundant_local_stratum1_2", "Redundant internal Stratum-1/2 clocks with GNSS anti-spoofing (no direct internet pool)", "bool"),
    ("drift_under_50ms_all_fw_siem", "Clock skew across firewalls, AD DCs and SIEM verified under 50ms", "bool"),
    ("udp123_amp_monlist_disabled", "External UDP/123 amplification blocked and monlist/mode-6 queries disabled", "bool"),
    ("clock_skew_alerts_siem", "Stratum demotion, NTP auth failure and >50ms clock skew trigger SIEM alerts", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified authenticated NTP/NTS/PTP time-sync findings", "text"),
]

_DEMO_NTP = [
    {
        "time_domain": "dc-core-meinberg-gnss-nts-01",
        "time_stack": "Meinberg LANTIME GNSS Stratum-1 + Chrony NTS (RFC 8915)",
        "nts_or_sha256_auth_enforced": True,
        "redundant_local_stratum1_2": True,
        "drift_under_50ms_all_fw_siem": True,
        "udp123_amp_monlist_disabled": True,
        "clock_skew_alerts_siem": True,
    },
    {
        "time_domain": "unauth-public-pool-ntp-drift",
        "time_stack": "Unauthenticated Public Pool NTP (4.2s Skew / Mode-6 Exposed)",
        "nts_or_sha256_auth_enforced": False,
        "redundant_local_stratum1_2": False,
        "drift_under_50ms_all_fw_siem": False,
        "udp123_amp_monlist_disabled": False,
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


def audit_ntp_nts_ptp_time_sync(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NTP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("nts_or_sha256_auth_enforced", False):
            risk += 30
            notes.append("Unauthenticated NTP vulnerable to time-spoofing attacks breaking TLS/Kerberos")
        if not item.get("redundant_local_stratum1_2", False):
            risk += 25
            notes.append("Devices sync directly to external internet NTP without redundant local Stratum-1/2")
        if not item.get("drift_under_50ms_all_fw_siem", False):
            risk += 20
            notes.append("Clock drift >50ms corrupts forensic SIEM log correlation across firewalls")
        if not item.get("udp123_amp_monlist_disabled", False):
            risk += 15
            notes.append("UDP/123 monlist/mode-6 exposure risks DDoS amplification abuse")
        if not item.get("clock_skew_alerts_siem", False):
            risk += 10
            notes.append("Clock-skew and Stratum-loss alerts not monitored in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "time_domain": str(item.get("time_domain", "unknown")),
            "time_stack": str(item.get("time_stack", "unknown")),
            "nts_or_sha256_auth_enforced": bool(item.get("nts_or_sha256_auth_enforced", False)),
            "redundant_local_stratum1_2": bool(item.get("redundant_local_stratum1_2", False)),
            "drift_under_50ms_all_fw_siem": bool(item.get("drift_under_50ms_all_fw_siem", False)),
            "udp123_amp_monlist_disabled": bool(item.get("udp123_amp_monlist_disabled", False)),
            "clock_skew_alerts_siem": bool(item.get("clock_skew_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ntp_nts_ptp_authenticated_time_sync_integrity_auditor",
        "standards": ["NIST SP 800-53 AU-8", "RFC 8915 (NTS)", "PCI-DSS v4.0.1 Req 10.6"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Authenticated NTP / NTS / PTP Time-Sync Integrity & Drift Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Time Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Time Domain | Stack | NTS/Auth | Local S1/S2 | <50ms Drift | No Amp | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['time_domain']} | {r['time_stack']} | "
            f"{'Yes' if r['nts_or_sha256_auth_enforced'] else 'No'} | "
            f"{'Yes' if r['redundant_local_stratum1_2'] else 'No'} | "
            f"{'Yes' if r['drift_under_50ms_all_fw_siem'] else 'No'} | "
            f"{'Yes' if r['udp123_amp_monlist_disabled'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ntp-nts-ptp-time-sync-sec/audit")
async def api_audit_ntp_nts(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ntp_nts_ptp_time_sync(body.get("items"))


@router.post("/network/ntp-nts-ptp-time-sync-sec.md", response_class=PlainTextResponse)
async def md_audit_ntp_nts(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ntp_nts_ptp_time_sync(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

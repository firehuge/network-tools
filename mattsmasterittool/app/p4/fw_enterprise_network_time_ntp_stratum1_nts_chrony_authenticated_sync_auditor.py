"""Enterprise Authenticated Network Time Sync (NTS RFC 8915 / Stratum-1) Auditor.

Evaluates enterprise firewall, SIEM and PKI time-synchronization tiers for
RFC 8915 Network Time Security (NTS) or authenticated NTP, redundant diverse
Stratum-1/2 clocks, strict noquery/nomodify amplification hardening blocking
monlist/mode-6 DDoS reflection, <50ms drift SLA preserving Kerberos/TLS/log
forensics, and SIEM clock-skew/stratum-loss alerting.
Aligned with RFC 8915 NTS, NIST SP 800-53 AU-8 & PCI DSS v4 Req 10.6.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NTS_TIME = [
    ("time_sync_domain", "Enterprise authenticated NTP / NTS Stratum-1 time-sync domain", "text"),
    ("time_server_stack", "Time Stack (Chrony NTS RFC 8915, Meinberg/Microchip Stratum-1, AWS Time Sync)", "text"),
    ("nts_rfc8915_or_auth_ntp", "RFC 8915 NTS or SHA-256 symmetric-key authenticated NTP enforced across FWs & SIEM", "bool"),
    ("redundant_diverse_stratum1_2", "At least 4 diverse Stratum-1/2 sources prevent falseticker spoofing & single-source drift", "bool"),
    ("noquery_monlist_ddos_hardened", "NTP restrict default noquery/nomodify/notrap blocks mode-6/monlist DDoS reflection", "bool"),
    ("drift_under_50ms_forensic_sla", "Measured fleet clock offset stays <50ms ensuring Kerberos, TLS & SIEM forensic accuracy", "bool"),
    ("clock_skew_stratum_loss_siem", "Clock-skew excursions, NTS handshake failures & stratum-loss events alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified authenticated network time sync (NTS / Stratum-1) findings", "text"),
]

_DEMO_NTS = [
    {
        "time_sync_domain": "prod-chrony-nts-rfc8915-stratum1-ha",
        "time_server_stack": "Chrony 4.5 + Dual Meinberg Stratum-1 (RFC 8915 NTS + noquery + <5ms Offset)",
        "nts_rfc8915_or_auth_ntp": True,
        "redundant_diverse_stratum1_2": True,
        "noquery_monlist_ddos_hardened": True,
        "drift_under_50ms_forensic_sla": True,
        "clock_skew_stratum_loss_siem": True,
    },
    {
        "time_sync_domain": "legacy-unauth-public-pool-ntp-open",
        "time_server_stack": "Unauthenticated ntpd -> Public Pool (Mode-6 Open / Single Source / 2s Drift)",
        "nts_rfc8915_or_auth_ntp": False,
        "redundant_diverse_stratum1_2": False,
        "noquery_monlist_ddos_hardened": False,
        "drift_under_50ms_forensic_sla": False,
        "clock_skew_stratum_loss_siem": False,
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


def audit_net_time_nts_rfc8915_stratum1(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NTS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("nts_rfc8915_or_auth_ntp", False):
            risk += 30
            notes.append("Unauthenticated NTP allows MITM time-shift attacks that invalidate TLS certs, HSTS & SIEM timelines")
        if not item.get("noquery_monlist_ddos_hardened", False):
            risk += 25
            notes.append("Open NTP mode-6/monlist queries expose perimeter servers as 500x DDoS amplification reflectors")
        if not item.get("redundant_diverse_stratum1_2", False):
            risk += 20
            notes.append("Single or non-diverse NTP upstream cannot detect a falseticker or survive upstream outage")
        if not item.get("drift_under_50ms_forensic_sla", False):
            risk += 15
            notes.append("Clock drift >50ms breaks cross-firewall incident timeline correlation and PCI DSS 10.6 compliance")
        if not item.get("clock_skew_stratum_loss_siem", False):
            risk += 10
            notes.append("NTP stratum-loss and NTS authentication failures not monitored in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "time_sync_domain": str(item.get("time_sync_domain", "unknown")),
            "time_server_stack": str(item.get("time_server_stack", "unknown")),
            "nts_rfc8915_or_auth_ntp": bool(item.get("nts_rfc8915_or_auth_ntp", False)),
            "redundant_diverse_stratum1_2": bool(item.get("redundant_diverse_stratum1_2", False)),
            "noquery_monlist_ddos_hardened": bool(item.get("noquery_monlist_ddos_hardened", False)),
            "drift_under_50ms_forensic_sla": bool(item.get("drift_under_50ms_forensic_sla", False)),
            "clock_skew_stratum_loss_siem": bool(item.get("clock_skew_stratum_loss_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_time_ntp_stratum1_nts_chrony_authenticated_sync_auditor",
        "standards": ["RFC 8915 NTS", "NIST SP 800-53 AU-8", "PCI DSS v4 Req 10.6"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Authenticated Network Time Sync (NTS RFC 8915 / Stratum-1) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Time Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Time Domain | Stack | NTS/Auth | 4+ Sources | Noquery | <50ms SLA | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['time_sync_domain']} | {r['time_server_stack']} | "
            f"{'Yes' if r['nts_rfc8915_or_auth_ntp'] else 'No'} | "
            f"{'Yes' if r['redundant_diverse_stratum1_2'] else 'No'} | "
            f"{'Yes' if r['noquery_monlist_ddos_hardened'] else 'No'} | "
            f"{'Yes' if r['drift_under_50ms_forensic_sla'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-time-nts-rfc8915-stratum1-sec/audit")
async def api_audit_net_time_nts(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_time_nts_rfc8915_stratum1(body.get("items"))


@router.post("/network/net-time-nts-rfc8915-stratum1-sec.md", response_class=PlainTextResponse)
async def md_audit_net_time_nts(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_time_nts_rfc8915_stratum1(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

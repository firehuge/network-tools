"""Enterprise IEEE 1588 PTP, GNSS Anti-Spoofing & NTP NTS (RFC 8915) Auditor.

Evaluates enterprise timing networks (financial MiFID II/FINRA, telecom, AD
Kerberos) for redundant multi-constellation GNSS/holdover grandmasters,
IEEE 1588v2.1/NTS (RFC 8915) authenticated time sync (zero UDP/123 amp or
clock-skew replay), strict peer ACLs blocking rogue time servers, GNSS
jamming/spoofing detection, and SIEM clock-drift/GPS-spoof alerting.
Aligned with NIST SP 800-53 AU-8, RFC 8915 NTS & IEEE 1588-2019 Security.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PTP_NTS = [
    ("timing_domain_name", "Enterprise PTP/NTP time-synchronization domain or grandmaster cluster", "text"),
    ("timing_stack", "Timing Stack (Microchip/Meinberg GNSS Grandmaster + IEEE 1588v2.1 + Chrony NTS)", "text"),
    ("redundant_gnss_holdover_gm", "Redundant multi-constellation GNSS grandmasters with rubidium/OCXO holdover deployed", "bool"),
    ("nts_rfc8915_or_ptp_auth_on", "RFC 8915 NTS or IEEE 1588v2.1/MACsec time-sync authentication enforced (no open NTP)", "bool"),
    ("ntp_amp_monlist_peer_acl_locked", "NTP monlist/mode-6 disabled and strict ACLs restrict stratum-1/2 peering to approved hosts", "bool"),
    ("gnss_jam_spoof_detector_active", "GNSS receiver jamming/spoofing anomaly detection and auto-holdover failover enabled", "bool"),
    ("clock_skew_gps_spoof_siem", "Clock-skew (>50ms), stratum drops and GNSS spoofing alerts stream to NOC/SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IEEE 1588 PTP, GNSS anti-spoofing & NTP NTS findings", "text"),
]

_DEMO_PTP = [
    {
        "timing_domain_name": "prod-trading-ad-meinberg-nts-ptp",
        "timing_stack": "Meinberg Dual GNSS + Rubidium Holdover (Chrony NTS RFC 8915 + IEEE 1588v2.1)",
        "redundant_gnss_holdover_gm": True,
        "nts_rfc8915_or_ptp_auth_on": True,
        "ntp_amp_monlist_peer_acl_locked": True,
        "gnss_jam_spoof_detector_active": True,
        "clock_skew_gps_spoof_siem": True,
    },
    {
        "timing_domain_name": "legacy-single-ntp-public-pool-open",
        "timing_stack": "Unauthenticated Public Pool NTP (Single VM / Open UDP 123 / No Drift Alerts)",
        "redundant_gnss_holdover_gm": False,
        "nts_rfc8915_or_ptp_auth_on": False,
        "ntp_amp_monlist_peer_acl_locked": False,
        "gnss_jam_spoof_detector_active": False,
        "clock_skew_gps_spoof_siem": False,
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


def audit_ptp_ieee1588_gnss_ntp_nts(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PTP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("nts_rfc8915_or_ptp_auth_on", False):
            risk += 30
            notes.append("Unauthenticated NTP/PTP allows MITM clock-skew attacks breaking Kerberos, TLS & audit logs")
        if not item.get("ntp_amp_monlist_peer_acl_locked", False):
            risk += 25
            notes.append("Unrestricted NTP mode-6/monlist or open peering enables DDoS reflection & rogue time injection")
        if not item.get("redundant_gnss_holdover_gm", False):
            risk += 20
            notes.append("Single GNSS/NTP source without holdover oscillator creates a timing SPOF")
        if not item.get("gnss_jam_spoof_detector_active", False):
            risk += 15
            notes.append("Missing GNSS anti-spoofing/jamming detection leaves grandmasters vulnerable to local RF spoofing")
        if not item.get("clock_skew_gps_spoof_siem", False):
            risk += 10
            notes.append("Clock-drift and GNSS spoofing anomalies not forwarded to NOC/SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "timing_domain_name": str(item.get("timing_domain_name", "unknown")),
            "timing_stack": str(item.get("timing_stack", "unknown")),
            "redundant_gnss_holdover_gm": bool(item.get("redundant_gnss_holdover_gm", False)),
            "nts_rfc8915_or_ptp_auth_on": bool(item.get("nts_rfc8915_or_ptp_auth_on", False)),
            "ntp_amp_monlist_peer_acl_locked": bool(item.get("ntp_amp_monlist_peer_acl_locked", False)),
            "gnss_jam_spoof_detector_active": bool(item.get("gnss_jam_spoof_detector_active", False)),
            "clock_skew_gps_spoof_siem": bool(item.get("clock_skew_gps_spoof_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_timing_ptp_ieee1588_gps_spoofing_ntp_nts_auditor",
        "standards": ["NIST SP 800-53 AU-8", "RFC 8915 NTS", "IEEE 1588-2019 Security"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise IEEE 1588 PTP, GNSS Anti-Spoofing & NTP NTS (RFC 8915) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Timing Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Timing Domain | Stack | Dual GNSS | NTS/PTP Auth | Peer ACL | Anti-Spoof | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['timing_domain_name']} | {r['timing_stack']} | "
            f"{'Yes' if r['redundant_gnss_holdover_gm'] else 'No'} | "
            f"{'Yes' if r['nts_rfc8915_or_ptp_auth_on'] else 'No'} | "
            f"{'Yes' if r['ntp_amp_monlist_peer_acl_locked'] else 'No'} | "
            f"{'Yes' if r['gnss_jam_spoof_detector_active'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ptp-ieee1588-gnss-ntp-nts-sec/audit")
async def api_audit_ptp_nts(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ptp_ieee1588_gnss_ntp_nts(body.get("items"))


@router.post("/network/ptp-ieee1588-gnss-ntp-nts-sec.md", response_class=PlainTextResponse)
async def md_audit_ptp_nts(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ptp_ieee1588_gnss_ntp_nts(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

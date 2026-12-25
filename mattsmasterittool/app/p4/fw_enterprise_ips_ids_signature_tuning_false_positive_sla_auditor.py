"""Enterprise Inline IPS/IDS Signature Freshness, CVE Blocking & Decrypted-Stream Auditor.

Evaluates NGFW/IPS engines (Palo Alto Threat Prevention, FortiGuard IPS,
Cisco Snort 3 / FMC, Suricata) for <24h automated signature updates, blocking
mode (reset-both/drop) on High/Critical CVEs, TLS-decrypted inspection feeds,
zero stale global CVE suppressions, and SIEM IPS-block telemetry.
Aligned with PCI-DSS v4.0.1 Req 11.5.1, NIST SP 800-94, and CISA BOD 22-01.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IPS_SIG = [
    ("ips_sensor_group", "Inline NGFW/IPS sensor group or perimeter inspection tier", "text"),
    ("ips_engine", "Engine (PAN-OS Threat Prevention, FortiGuard IPS, Snort 3, Suricata)", "text"),
    ("sig_updates_under_24h", "Automated IPS/vulnerability signature feeds update every <=24 hours", "bool"),
    ("high_crit_cve_blocking_on", "High & Critical CVE signatures enforce Drop/Reset-Both (not Alert-Only)", "bool"),
    ("tls_decrypted_stream_fed", "Decrypted inbound/outbound TLS traffic inspected by inline IPS engine", "bool"),
    ("no_stale_global_suppressions", "IPS signature exclusions scoped to specific hosts with expiry dates", "bool"),
    ("ips_blocks_streamed_siem", "IPS blocks, exploit signatures and sensor health alerts streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified inline IPS/IDS signature freshness & blocking findings", "text"),
]

_DEMO_IPS = [
    {
        "ips_sensor_group": "prod-dmz-panos-threat-prev",
        "ips_engine": "Palo Alto Threat Prevention + FortiGuard IPS",
        "sig_updates_under_24h": True,
        "high_crit_cve_blocking_on": True,
        "tls_decrypted_stream_fed": True,
        "no_stale_global_suppressions": True,
        "ips_blocks_streamed_siem": True,
    },
    {
        "ips_sensor_group": "branch-ips-alert-only-stale",
        "ips_engine": "Legacy IPS (Alert-Only Mode, 60-Day Stale Signatures)",
        "sig_updates_under_24h": False,
        "high_crit_cve_blocking_on": False,
        "tls_decrypted_stream_fed": False,
        "no_stale_global_suppressions": False,
        "ips_blocks_streamed_siem": False,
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


def audit_inline_ips_cve_freshness(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IPS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("high_crit_cve_blocking_on", False):
            risk += 30
            notes.append("High/Critical CVE IPS signatures left in Alert-Only instead of Drop/Reset-Both")
        if not item.get("sig_updates_under_24h", False):
            risk += 25
            notes.append("IPS signature feed is stale (>24h) leaving zero-day/KEV exploits unblocked")
        if not item.get("tls_decrypted_stream_fed", False):
            risk += 20
            notes.append("Inline IPS blind to exploits carried inside encrypted TLS sessions")
        if not item.get("no_stale_global_suppressions", False):
            risk += 15
            notes.append("Global unexpired IPS signature suppressions weaken exploit protection")
        if not item.get("ips_blocks_streamed_siem", False):
            risk += 10
            notes.append("IPS drop events and sensor health alerts not streamed to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ips_sensor_group": str(item.get("ips_sensor_group", "unknown")),
            "ips_engine": str(item.get("ips_engine", "unknown")),
            "sig_updates_under_24h": bool(item.get("sig_updates_under_24h", False)),
            "high_crit_cve_blocking_on": bool(item.get("high_crit_cve_blocking_on", False)),
            "tls_decrypted_stream_fed": bool(item.get("tls_decrypted_stream_fed", False)),
            "no_stale_global_suppressions": bool(item.get("no_stale_global_suppressions", False)),
            "ips_blocks_streamed_siem": bool(item.get("ips_blocks_streamed_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ips_ids_signature_tuning_false_positive_sla_auditor",
        "standards": ["PCI-DSS v4.0.1 Req 11.5.1", "NIST SP 800-94", "CISA BOD 22-01"],
        "total_groups": len(results),
        "critical_groups": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Inline IPS/IDS Signature Freshness, CVE Blocking & Decrypted-Stream Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **IPS Sensor Groups Audited:** {report['total_groups']} ({report['critical_groups']} critical)",
        "",
        "| Sensor Group | Engine | <24h Sigs | Block Crit | TLS Fed | Clean Excl | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ips_sensor_group']} | {r['ips_engine']} | "
            f"{'Yes' if r['sig_updates_under_24h'] else 'No'} | "
            f"{'Yes' if r['high_crit_cve_blocking_on'] else 'No'} | "
            f"{'Yes' if r['tls_decrypted_stream_fed'] else 'No'} | "
            f"{'Yes' if r['no_stale_global_suppressions'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/inline-ips-ids-cve-sig-freshness/audit")
async def api_audit_ips_sig(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_inline_ips_cve_freshness(body.get("items"))


@router.post("/network/inline-ips-ids-cve-sig-freshness.md", response_class=PlainTextResponse)
async def md_audit_ips_sig(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_inline_ips_cve_freshness(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

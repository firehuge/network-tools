"""Enterprise Full-PCAP Network Forensics (Arkime / Endace) & Chain-of-Custody Auditor.

Evaluates continuous full-packet-capture (PCAP) forensic appliances at internet
edge & crown-jewel DC tiers for lossless line-rate capture (0% packet drops),
>=14-day rolling full-PCAP + 90-day flow/Zeek index retention, AES-256
encrypted storage with dual-approval RBAC & SHA-256 chain-of-custody hashing,
automated SIEM/EDR trigger-based PCAP carving, and SIEM drop/export alerting.
Aligned with NIST SP 800-86 Digital Forensics & OMB M-21-31 EL3 Logging.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PCAP_FORENSICS = [
    ("pcap_forensics_tier", "Enterprise continuous full-PCAP network forensics capture tier", "text"),
    ("pcap_appliance_stack", "PCAP Stack (EndaceProbe, Arkime/Moloch, NetScout Omnis, ExtraHop Trace)", "text"),
    ("lossless_linerate_capture", "Line-rate optical TAP full-PCAP capture verified lossless (<0.1% drops) at edge & core", "bool"),
    ("retention_14d_pcap_90d_index", "Rolling >=14-day full PCAP + >=90-day indexed flow/Zeek metadata meets IR hunt SLA", "bool"),
    ("aes256_rbac_sha256_custody", "PCAP storage AES-256 encrypted with dual-approval RBAC & SHA-256 chain-of-custody", "bool"),
    ("siem_soar_auto_pcap_carve", "High-severity SIEM/EDR alerts automatically carve & preserve immutable PCAP slices", "bool"),
    ("pcap_drop_export_audit_siem", "Capture ring-buffer drops & every analyst PCAP download/export audited in SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified full-PCAP network forensics & chain-of-custody findings", "text"),
]

_DEMO_PCAP = [
    {
        "pcap_forensics_tier": "prod-endace-arkime-14d-lossless-custody",
        "pcap_appliance_stack": "EndaceProbe + Arkime (0% Drop Optical TAP + 14d PCAP + AES-256/SHA-256 + SOAR Carve)",
        "lossless_linerate_capture": True,
        "retention_14d_pcap_90d_index": True,
        "aes256_rbac_sha256_custody": True,
        "siem_soar_auto_pcap_carve": True,
        "pcap_drop_export_audit_siem": True,
    },
    {
        "pcap_forensics_tier": "legacy-no-continuous-pcap-adhoc-tcpdump",
        "pcap_appliance_stack": "Ad-Hoc Manual tcpdump (No Continuous PCAP / Unencrypted Disk / No Chain-of-Custody)",
        "lossless_linerate_capture": False,
        "retention_14d_pcap_90d_index": False,
        "aes256_rbac_sha256_custody": False,
        "siem_soar_auto_pcap_carve": False,
        "pcap_drop_export_audit_siem": False,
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


def audit_net_forensics_full_pcap_custody(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PCAP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("retention_14d_pcap_90d_index", False):
            risk += 30
            notes.append("Without >=14d rolling full PCAP, IR teams cannot prove whether CUI/PII was actually exfiltrated")
        if not item.get("lossless_linerate_capture", False):
            risk += 25
            notes.append("Packet drops during traffic spikes corrupt TCP payload reconstruction for breach forensics")
        if not item.get("aes256_rbac_sha256_custody", False):
            risk += 20
            notes.append("Unencrypted PCAP archives without dual-approval RBAC & SHA-256 hashing fail legal admissibility")
        if not item.get("siem_soar_auto_pcap_carve", False):
            risk += 15
            notes.append("Manual PCAP retrieval risks rolling-buffer overwrite before analysts triage weekend alerts")
        if not item.get("pcap_drop_export_audit_siem", False):
            risk += 10
            notes.append("PCAP capture drops and sensitive analyst packet downloads not audited in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "pcap_forensics_tier": str(item.get("pcap_forensics_tier", "unknown")),
            "pcap_appliance_stack": str(item.get("pcap_appliance_stack", "unknown")),
            "lossless_linerate_capture": bool(item.get("lossless_linerate_capture", False)),
            "retention_14d_pcap_90d_index": bool(item.get("retention_14d_pcap_90d_index", False)),
            "aes256_rbac_sha256_custody": bool(item.get("aes256_rbac_sha256_custody", False)),
            "siem_soar_auto_pcap_carve": bool(item.get("siem_soar_auto_pcap_carve", False)),
            "pcap_drop_export_audit_siem": bool(item.get("pcap_drop_export_audit_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_packet_capture_full_pcap_forensics_retention_auditor",
        "standards": ["NIST SP 800-86 Digital Forensics", "OMB M-21-31 EL3 Logging"],
        "total_tiers": len(results),
        "critical_tiers": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Full-PCAP Network Forensics & Chain-of-Custody Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **PCAP Tiers Audited:** {report['total_tiers']} ({report['critical_tiers']} critical)",
        "",
        "| PCAP Tier | Stack | Lossless | 14d/90d | AES/SHA256 | SOAR Carve | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['pcap_forensics_tier']} | {r['pcap_appliance_stack']} | "
            f"{'Yes' if r['lossless_linerate_capture'] else 'No'} | "
            f"{'Yes' if r['retention_14d_pcap_90d_index'] else 'No'} | "
            f"{'Yes' if r['aes256_rbac_sha256_custody'] else 'No'} | "
            f"{'Yes' if r['siem_soar_auto_pcap_carve'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/net-forensics-full-pcap-custody-sec/audit")
async def api_audit_pcap_forensics(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_net_forensics_full_pcap_custody(body.get("items"))


@router.post("/network/net-forensics-full-pcap-custody-sec.md", response_class=PlainTextResponse)
async def md_audit_pcap_forensics(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_net_forensics_full_pcap_custody(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""Enterprise HTTP/3 & QUIC (UDP/443) TLS-Inspection Bypass Governance Auditor.

Evaluates NGFW and SWG egress policies for controlled QUIC/UDP-443 handling:
decrypting QUIC natively or explicitly denying UDP/443 to force inspectable
TLS 1.3 TCP/443 fallback, blocking DoH/DoQ evasion, scoping approved media UDP
exceptions, and streaming evasion telemetry to SIEM.
Aligned with NIST SP 800-53 SC-7 / SI-4 and NSA Encrypted Traffic Inspection.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_QUIC_GOV = [
    ("egress_firewall", "Enterprise egress NGFW or SWG policy profile", "text"),
    ("platform", "Platform (Palo Alto PAN-OS 11, FortiGate 7.4, Zscaler ZIA, Cisco FTD)", "text"),
    ("quic_decrypted_or_blocked", "UDP/443 QUIC is either natively decrypted or blocked to force TCP/443 TLS inspect", "bool"),
    ("doh_doq_bypass_blocked", "External DNS-over-HTTPS (DoH) and DNS-over-QUIC (DoQ) resolvers blocked", "bool"),
    ("ech_uninspected_governed", "Encrypted Client Hello (ECH) governed so SNI/URL filtering is not blinded", "bool"),
    ("udp_exceptions_scoped", "Approved conferencing UDP exceptions scoped to vendor CIDRs/App-IDs only", "bool"),
    ("quic_evasion_logs_siem", "QUIC/DoH/DoQ deny and decryption-bypass events streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified HTTP/3 & QUIC TLS-inspection bypass findings", "text"),
]

_DEMO_QUIC = [
    {
        "egress_firewall": "hq-panos11-egress-tls-inspect",
        "platform": "Palo Alto PAN-OS 11.1 + App-ID QUIC Block",
        "quic_decrypted_or_blocked": True,
        "doh_doq_bypass_blocked": True,
        "ech_uninspected_governed": True,
        "udp_exceptions_scoped": True,
        "quic_evasion_logs_siem": True,
    },
    {
        "egress_firewall": "branch-wide-open-udp443",
        "platform": "Legacy NGFW Allowing Uninspected UDP/443",
        "quic_decrypted_or_blocked": False,
        "doh_doq_bypass_blocked": False,
        "ech_uninspected_governed": False,
        "udp_exceptions_scoped": False,
        "quic_evasion_logs_siem": False,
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


def audit_http3_quic_inspection(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_QUIC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("quic_decrypted_or_blocked", False):
            risk += 30
            notes.append("Uninspected UDP/443 QUIC bypasses TLS decryption, DLP and URL filtering")
        if not item.get("doh_doq_bypass_blocked", False):
            risk += 25
            notes.append("Public DoH/DoQ resolvers bypass internal DNS security and RPZ logging")
        if not item.get("ech_uninspected_governed", False):
            risk += 20
            notes.append("Encrypted Client Hello (ECH) blinds non-decrypted SNI policy enforcement")
        if not item.get("udp_exceptions_scoped", False):
            risk += 15
            notes.append("Broad UDP/443 allow rules lack App-ID or destination CIDR scoping")
        if not item.get("quic_evasion_logs_siem", False):
            risk += 10
            notes.append("QUIC/DoH/DoQ bypass attempts not logged or forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "egress_firewall": str(item.get("egress_firewall", "unknown")),
            "platform": str(item.get("platform", "unknown")),
            "quic_decrypted_or_blocked": bool(item.get("quic_decrypted_or_blocked", False)),
            "doh_doq_bypass_blocked": bool(item.get("doh_doq_bypass_blocked", False)),
            "ech_uninspected_governed": bool(item.get("ech_uninspected_governed", False)),
            "udp_exceptions_scoped": bool(item.get("udp_exceptions_scoped", False)),
            "quic_evasion_logs_siem": bool(item.get("quic_evasion_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_http3_quic_udp443_inspection_bypass_auditor",
        "standards": ["NIST SP 800-53 SC-7 / SI-4", "NSA Encrypted Traffic Inspection"],
        "total_firewalls": len(results),
        "critical_firewalls": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise HTTP/3 & QUIC (UDP/443) TLS-Inspection Bypass Governance Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Egress Policies Audited:** {report['total_firewalls']} ({report['critical_firewalls']} critical)",
        "",
        "| Policy | Platform | QUIC Gov | Block DoH/DoQ | ECH Gov | Scoped UDP | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['egress_firewall']} | {r['platform']} | "
            f"{'Yes' if r['quic_decrypted_or_blocked'] else 'No'} | "
            f"{'Yes' if r['doh_doq_bypass_blocked'] else 'No'} | "
            f"{'Yes' if r['ech_uninspected_governed'] else 'No'} | "
            f"{'Yes' if r['udp_exceptions_scoped'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/http3-quic-udp443-inspection-bypass/audit")
async def api_audit_quic_gov(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_http3_quic_inspection(body.get("items"))


@router.post("/network/http3-quic-udp443-inspection-bypass.md", response_class=PlainTextResponse)
async def md_audit_quic_gov(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_http3_quic_inspection(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""Enterprise Unsanctioned DoH / DoT / QUIC-HTTP3 Egress Bypass Guard Auditor.

Evaluates egress perimeters for blocking unsanctioned third-party DoH & DoT
(TCP/853) resolvers, controlling UDP/443 QUIC/HTTP3 (full inspection or clean
TCP/443 fallback), blocking direct client external UDP/TCP 53 egress, governing
ECH/ESNI inspection blind spots, and SIEM DoH/DoT-bypass alerting.
Aligned with NSA/CISA Encrypted DNS Guidance & NIST SP 800-81-2.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_DOH_QUIC = [
    ("egress_perimeter_zone", "Enterprise internet egress firewall or SASE DNS-inspection zone", "text"),
    ("inspection_stack", "Egress Stack (PAN-OS App-ID DoH/QUIC + Protective DNS RPZ + Browser Policy)", "text"),
    ("third_party_doh_dot_blocked", "Unsanctioned external DoH resolvers and DoT (TCP/853) blocked by App-ID & canary domain", "bool"),
    ("quic_udp443_inspected_or_fallback", "UDP/443 QUIC/HTTP3 either fully decrypted or cleanly blocked to force inspected TCP/443", "bool"),
    ("direct_client_port53_blocked", "Direct external UDP/TCP 53 egress blocked from all client VLANs (enterprise resolvers only)", "bool"),
    ("ech_esni_blindspot_governed", "Encrypted Client Hello (ECH) governed via enterprise browser policy & firewall inspection", "bool"),
    ("doh_dot_bypass_hits_siem", "Attempted DoH/DoT/direct-53 DNS-bypass hits stream in real time to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified DoH, DoT & QUIC/HTTP3 egress inspection bypass findings", "text"),
]

_DEMO_DOH = [
    {
        "egress_perimeter_zone": "prod-egress-panos-doh-quic-guarded",
        "inspection_stack": "PAN-OS App-ID (DoH/DoT Blocked + QUIC Fallback to Inspected TLS + No Direct 53)",
        "third_party_doh_dot_blocked": True,
        "quic_udp443_inspected_or_fallback": True,
        "direct_client_port53_blocked": True,
        "ech_esni_blindspot_governed": True,
        "doh_dot_bypass_hits_siem": True,
    },
    {
        "egress_perimeter_zone": "legacy-open-udp443-doh-blindspot",
        "inspection_stack": "Unrestricted Egress (Open Public DoH/DoT 853 / Uninspected QUIC / Direct Port 53)",
        "third_party_doh_dot_blocked": False,
        "quic_udp443_inspected_or_fallback": False,
        "direct_client_port53_blocked": False,
        "ech_esni_blindspot_governed": False,
        "doh_dot_bypass_hits_siem": False,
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


def audit_doh_dot_quic_egress_bypass(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_DOH
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("third_party_doh_dot_blocked", False):
            risk += 30
            notes.append("Open third-party DoH/DoT lets malware and browsers completely bypass Protective DNS/RPZ")
        if not item.get("quic_udp443_inspected_or_fallback", False):
            risk += 25
            notes.append("Uninspected UDP/443 QUIC/HTTP3 creates a massive encrypted blind spot around TLS inspection")
        if not item.get("direct_client_port53_blocked", False):
            risk += 20
            notes.append("Direct client UDP/TCP 53 egress enables covert DNS-tunneling C2 bypassing internal DNS logs")
        if not item.get("ech_esni_blindspot_governed", False):
            risk += 15
            notes.append("Ungoverned Encrypted Client Hello (ECH) hides destination SNI from URL filtering & DLP")
        if not item.get("doh_dot_bypass_hits_siem", False):
            risk += 10
            notes.append("DoH/DoT/direct-53 bypass attempts not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "egress_perimeter_zone": str(item.get("egress_perimeter_zone", "unknown")),
            "inspection_stack": str(item.get("inspection_stack", "unknown")),
            "third_party_doh_dot_blocked": bool(item.get("third_party_doh_dot_blocked", False)),
            "quic_udp443_inspected_or_fallback": bool(item.get("quic_udp443_inspected_or_fallback", False)),
            "direct_client_port53_blocked": bool(item.get("direct_client_port53_blocked", False)),
            "ech_esni_blindspot_governed": bool(item.get("ech_esni_blindspot_governed", False)),
            "doh_dot_bypass_hits_siem": bool(item.get("doh_dot_bypass_hits_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_dns_over_https_doh_dot_bypass_blocking_inspection_auditor",
        "standards": ["NSA/CISA Encrypted DNS Guidance", "NIST SP 800-81-2"],
        "total_zones": len(results),
        "critical_zones": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Unsanctioned DoH / DoT / QUIC-HTTP3 Egress Bypass Guard Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Egress Zones Audited:** {report['total_zones']} ({report['critical_zones']} critical)",
        "",
        "| Egress Zone | Stack | DoH/DoT Blk | QUIC Guard | No Direct 53 | ECH Gov | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['egress_perimeter_zone']} | {r['inspection_stack']} | "
            f"{'Yes' if r['third_party_doh_dot_blocked'] else 'No'} | "
            f"{'Yes' if r['quic_udp443_inspected_or_fallback'] else 'No'} | "
            f"{'Yes' if r['direct_client_port53_blocked'] else 'No'} | "
            f"{'Yes' if r['ech_esni_blindspot_governed'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/doh-dot-quic-egress-bypass-guard/audit")
async def api_audit_doh_quic(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_doh_dot_quic_egress_bypass(body.get("items"))


@router.post("/network/doh-dot-quic-egress-bypass-guard.md", response_class=PlainTextResponse)
async def md_audit_doh_quic(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_doh_dot_quic_egress_bypass(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

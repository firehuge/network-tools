"""Enterprise BGP Monitoring Protocol (BMP / RFC 7854) Route-Hijack Telemetry Auditor.

Evaluates edge & core BGP routers streaming real-time BMP (RFC 7854 / RFC 8671)
pre-policy Adj-RIB-In, Loc-RIB, and Adj-RIB-Out telemetry to collectors (OpenBMP,
pmacct, GoBMP): encrypted BMP transport over IPsec/OOB VRF, sub-second alerting
on RPKI-invalid announcements, unexpected origin-AS changes and route leaks,
and immutable 90-day BGP routing forensics retention.
Aligned with IETF RFC 7854, RFC 8671 & NIST SP 800-189 Resilient Interdomain Routing.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_BGP_BMP = [
    ("bgp_bmp_domain", "Enterprise BGP Monitoring Protocol (BMP / RFC 7854) monitoring domain", "text"),
    ("bmp_collector_stack", "BMP Stack (OpenBMP, pmacct, GoBMP, Kentik BMP over IOS-XR/Junos/EOS)", "text"),
    ("pre_post_policy_rib_streamed", "Pre-policy Adj-RIB-In, Loc-RIB & Adj-RIB-Out (RFC 8671) streamed in real time", "bool"),
    ("bmp_transport_oob_encrypted", "BMP TCP collector sessions restricted to OOB management VRF with IPsec/TLS encryption", "bool"),
    ("hijack_leak_subsecond_alerting", "Automated sub-second alerts fire on origin-AS hijack, sub-prefix & route-leak anomalies", "bool"),
    ("rpki_rov_invalid_telemetry", "RPKI-invalid rejected prefixes & peer-down reason codes correlated with BMP feed", "bool"),
    ("bgp_forensic_90d_siem_retained", "90-day immutable BMP route-change history archived & integrated with SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified BGP Monitoring Protocol (BMP / RFC 7854) findings", "text"),
]

_DEMO_BMP = [
    {
        "bgp_bmp_domain": "prod-edge-asn-bmp-rfc7854-telemetry",
        "bmp_collector_stack": "IOS-XR/EOS -> OpenBMP + pmacct (Pre/Post-Policy RIB + OOB IPsec + Hijack Alerts)",
        "pre_post_policy_rib_streamed": True,
        "bmp_transport_oob_encrypted": True,
        "hijack_leak_subsecond_alerting": True,
        "rpki_rov_invalid_telemetry": True,
        "bgp_forensic_90d_siem_retained": True,
    },
    {
        "bgp_bmp_domain": "legacy-snmp-only-bgp-polling",
        "bmp_collector_stack": "Legacy 5-Minute SNMP Peer Polling (No BMP / No Pre-Policy RIB / No Hijack Alerts)",
        "pre_post_policy_rib_streamed": False,
        "bmp_transport_oob_encrypted": False,
        "hijack_leak_subsecond_alerting": False,
        "rpki_rov_invalid_telemetry": False,
        "bgp_forensic_90d_siem_retained": False,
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


def audit_bgp_bmp_telemetry(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_BMP
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("pre_post_policy_rib_streamed", False):
            risk += 30
            notes.append("Missing BMP pre-policy Adj-RIB-In streaming blinds NOC/SOC to malicious routes dropped or accepted before policy")
        if not item.get("hijack_leak_subsecond_alerting", False):
            risk += 25
            notes.append("No real-time origin-AS hijack or route-leak alerting delays BGP incident response from seconds to hours")
        if not item.get("bmp_transport_oob_encrypted", False):
            risk += 20
            notes.append("Unencrypted in-band BMP collector sessions expose full internal routing tables to eavesdropping")
        if not item.get("rpki_rov_invalid_telemetry", False):
            risk += 15
            notes.append("RPKI-invalid rejections and peer-down flaps are not correlated in BMP telemetry")
        if not item.get("bgp_forensic_90d_siem_retained", False):
            risk += 10
            notes.append("Lack of 90-day BMP history prevents post-incident reconstruction of transient BGP hijacks")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "bgp_bmp_domain": str(item.get("bgp_bmp_domain", "unknown")),
            "bmp_collector_stack": str(item.get("bmp_collector_stack", "unknown")),
            "pre_post_policy_rib_streamed": bool(item.get("pre_post_policy_rib_streamed", False)),
            "bmp_transport_oob_encrypted": bool(item.get("bmp_transport_oob_encrypted", False)),
            "hijack_leak_subsecond_alerting": bool(item.get("hijack_leak_subsecond_alerting", False)),
            "rpki_rov_invalid_telemetry": bool(item.get("rpki_rov_invalid_telemetry", False)),
            "bgp_forensic_90d_siem_retained": bool(item.get("bgp_forensic_90d_siem_retained", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_bgp_monitoring_protocol_bmp_rfc7854_route_hijack_auditor",
        "standards": ["IETF RFC 7854 (BMP)", "IETF RFC 8671", "NIST SP 800-189"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise BGP Monitoring Protocol (BMP / RFC 7854) Route-Hijack Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **BMP Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| BMP Domain | Collector Stack | Pre/Post RIB | OOB Encrypted | Hijack Alerts | RPKI Corr | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['bgp_bmp_domain']} | {r['bmp_collector_stack']} | "
            f"{'Yes' if r['pre_post_policy_rib_streamed'] else 'No'} | "
            f"{'Yes' if r['bmp_transport_oob_encrypted'] else 'No'} | "
            f"{'Yes' if r['hijack_leak_subsecond_alerting'] else 'No'} | "
            f"{'Yes' if r['rpki_rov_invalid_telemetry'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bgp-bmp-rfc7854-adjribin-hijack-sec/audit")
async def api_audit_bgp_bmp(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_bgp_bmp_telemetry(body.get("items"))


@router.post("/network/bgp-bmp-rfc7854-adjribin-hijack-sec.md", response_class=PlainTextResponse)
async def md_audit_bgp_bmp(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_bgp_bmp_telemetry(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""Enterprise Network Packet Broker (Gigamon / Ixia) TAP & Inline TLS Decrypt Auditor.

Evaluates visibility fabrics for fail-open hardware optical TAPs covering 100%
of perimeter & core trunks (zero oversubscribed SPAN drops), centralized inline
TLS 1.3 decrypt-once-feed-many inspection with privacy exclusions, PII/PCI
packet masking before non-CDE tools, HSM/OOB broker hardening, and SIEM alerts.
Aligned with NIST SP 800-94 IDPS Visibility & NSA TLS Inspection Guidance.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_NPB_TAP = [
    ("visibility_fabric_name", "Enterprise Network Packet Broker (NPB) & optical TAP visibility fabric", "text"),
    ("npb_platform_stack", "NPB Stack (Gigamon GigaVUE, Keysight Ixia Vision, Arista DANZ Monitoring Fabric)", "text"),
    ("optical_taps_zero_span_drops", "Fail-open hardware optical TAPs cover 100% of core/perimeter trunks (zero SPAN drops)", "bool"),
    ("tls13_decrypt_once_feed_many", "Inline TLS 1.3 decrypt-once-feed-many feeds IDS/NDR/DLP with healthcare/finance bypass", "bool"),
    ("pii_pci_packet_masking_active", "Sensitive PAN/PII payloads masked at NPB before forwarding to non-CDE analytics tools", "bool"),
    ("oob_broker_hsm_key_protected", "NPB management strictly OOB with HSM-protected TLS inspection CA keys & MFA RBAC", "bool"),
    ("tap_bypass_tool_drop_siem", "Inline bypass fail-overs, tool-port packet drops and TLS-decrypt errors alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified NPB optical TAP & inline TLS decryption visibility findings", "text"),
]

_DEMO_NPB = [
    {
        "visibility_fabric_name": "prod-dc-gigamon-tap-tls13-hsm",
        "npb_platform_stack": "Gigamon GigaVUE-HC3 + Optical Bypass TAPs (TLS 1.3 Inline + PCI Masking + HSM OOB)",
        "optical_taps_zero_span_drops": True,
        "tls13_decrypt_once_feed_many": True,
        "pii_pci_packet_masking_active": True,
        "oob_broker_hsm_key_protected": True,
        "tap_bypass_tool_drop_siem": True,
    },
    {
        "visibility_fabric_name": "legacy-oversubscribed-span-blind-tls",
        "npb_platform_stack": "Switch SPAN Ports Only (Packet Drops / No TLS 1.3 Decrypt / Unmasked Feeds)",
        "optical_taps_zero_span_drops": False,
        "tls13_decrypt_once_feed_many": False,
        "pii_pci_packet_masking_active": False,
        "oob_broker_hsm_key_protected": False,
        "tap_bypass_tool_drop_siem": False,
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


def audit_npb_gigamon_tap_tls_decrypt(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_NPB
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tls13_decrypt_once_feed_many", False):
            risk += 30
            notes.append("No inline TLS 1.3 decryption leaves IDS/NDR/DLP blind to >90% of encrypted malware & C2 traffic")
        if not item.get("optical_taps_zero_span_drops", False):
            risk += 25
            notes.append("Oversubscribed switch SPAN ports silently drop burst attack packets before security tools see them")
        if not item.get("oob_broker_hsm_key_protected", False):
            risk += 20
            notes.append("Unprotected TLS inspection CA keys on an in-band packet broker create a catastrophic MITM key-theft target")
        if not item.get("pii_pci_packet_masking_active", False):
            risk += 15
            notes.append("Unmasked decrypted packets sent to non-CDE tools expand PCI DSS/HIPAA compliance scope")
        if not item.get("tap_bypass_tool_drop_siem", False):
            risk += 10
            notes.append("Inline tool bypass events and NPB drop counters not alerted in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "visibility_fabric_name": str(item.get("visibility_fabric_name", "unknown")),
            "npb_platform_stack": str(item.get("npb_platform_stack", "unknown")),
            "optical_taps_zero_span_drops": bool(item.get("optical_taps_zero_span_drops", False)),
            "tls13_decrypt_once_feed_many": bool(item.get("tls13_decrypt_once_feed_many", False)),
            "pii_pci_packet_masking_active": bool(item.get("pii_pci_packet_masking_active", False)),
            "oob_broker_hsm_key_protected": bool(item.get("oob_broker_hsm_key_protected", False)),
            "tap_bypass_tool_drop_siem": bool(item.get("tap_bypass_tool_drop_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_network_packet_broker_npb_tap_ssl_decrypt_mirror_auditor",
        "standards": ["NIST SP 800-94 IDPS Visibility", "NSA TLS Inspection Guidance"],
        "total_fabrics": len(results),
        "critical_fabrics": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Network Packet Broker (Gigamon / Ixia) TAP & Inline TLS Decrypt Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Visibility Fabrics Audited:** {report['total_fabrics']} ({report['critical_fabrics']} critical)",
        "",
        "| Visibility Fabric | Stack | Optical TAP | TLS 1.3 | PII Mask | HSM OOB | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['visibility_fabric_name']} | {r['npb_platform_stack']} | "
            f"{'Yes' if r['optical_taps_zero_span_drops'] else 'No'} | "
            f"{'Yes' if r['tls13_decrypt_once_feed_many'] else 'No'} | "
            f"{'Yes' if r['pii_pci_packet_masking_active'] else 'No'} | "
            f"{'Yes' if r['oob_broker_hsm_key_protected'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/npb-gigamon-tap-tls-decrypt-sec/audit")
async def api_audit_npb_tap(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_npb_gigamon_tap_tls_decrypt(body.get("items"))


@router.post("/network/npb-gigamon-tap-tls-decrypt-sec.md", response_class=PlainTextResponse)
async def md_audit_npb_tap(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_npb_gigamon_tap_tls_decrypt(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

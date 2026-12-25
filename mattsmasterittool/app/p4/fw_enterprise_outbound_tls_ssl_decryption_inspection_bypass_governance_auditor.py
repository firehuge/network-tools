"""Enterprise Outbound TLS 1.3 SSL-Decryption Inspection & Privacy-Bypass Auditor.

Evaluates NGFW/SWG outbound TLS decryption (PAN-OS SSL Forward Proxy,
FortiGate Deep Inspection, Zscaler ZIA, Netskope) for high-risk category
decryption (NRD, uncategorized, file-sharing, GenAI), audited privacy bypass
lists (healthcare/banking), QUIC/UDP-443 evasion control, HSM sub-CA key
protection with zero cipher downgrade, and SIEM decrypt-error alerting.
Aligned with NSA/CISA Managing TLS Inspection Guidance & NIST SP 800-52 Rev 2.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_TLS_DECRYPT = [
    ("tls_inspect_gateway", "Enterprise NGFW or SWG outbound TLS decryption gateway", "text"),
    ("inspect_platform", "Inspection Stack (PAN-OS SSL Forward Proxy, FortiGate Deep, Zscaler ZIA)", "text"),
    ("high_risk_categories_decrypted", "Outbound TLS 1.3 decrypted for NRD, uncategorized, file-sharing & GenAI categories", "bool"),
    ("privacy_bypass_list_governed", "Healthcare/banking/pinned-app bypass lists are minimal, ticketed & reviewed quarterly", "bool"),
    ("quic_udp443_evasion_blocked", "QUIC (UDP/443) is inspected or blocked to force inspectable HTTPS/TCP fallback", "bool"),
    ("hsm_subca_no_cipher_downgrade", "Decryption sub-CA key protected by HSM/TPM and refuses TLS <1.2 or weak ciphers", "bool"),
    ("decrypt_errors_bypasses_siem", "SSL decryption failures, cert-validation drops & bypass edits stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified outbound TLS decryption inspection & bypass-governance findings", "text"),
]

_DEMO_TLS_DEC = [
    {
        "tls_inspect_gateway": "prod-panos-ssl-fwd-proxy-hsm",
        "inspect_platform": "PAN-OS TLS 1.3 Forward Proxy (HSM Sub-CA + QUIC Blocked + Audited Bypass)",
        "high_risk_categories_decrypted": True,
        "privacy_bypass_list_governed": True,
        "quic_udp443_evasion_blocked": True,
        "hsm_subca_no_cipher_downgrade": True,
        "decrypt_errors_bypasses_siem": True,
    },
    {
        "tls_inspect_gateway": "branch-swg-no-decrypt-open-quic",
        "inspect_platform": "Blind Egress Firewall (No TLS Decryption / Open QUIC UDP-443 / Broad Bypasses)",
        "high_risk_categories_decrypted": False,
        "privacy_bypass_list_governed": False,
        "quic_udp443_evasion_blocked": False,
        "hsm_subca_no_cipher_downgrade": False,
        "decrypt_errors_bypasses_siem": False,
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


def audit_tls_decrypt_inspection_gov(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_TLS_DEC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("high_risk_categories_decrypted", False):
            risk += 30
            notes.append("Uninspected outbound TLS to NRD/uncategorized/file-sharing hides C2 & malware payloads")
        if not item.get("quic_udp443_evasion_blocked", False):
            risk += 25
            notes.append("Unblocked QUIC (UDP/443) allows browsers and malware to bypass TLS inspection")
        if not item.get("hsm_subca_no_cipher_downgrade", False):
            risk += 20
            notes.append("Weak cipher fallback or unprotected sub-CA private key weakens enterprise TLS trust")
        if not item.get("privacy_bypass_list_governed", False):
            risk += 15
            notes.append("Ungoverned SSL bypass lists accumulate broad wildcards that blind threat prevention")
        if not item.get("decrypt_errors_bypasses_siem", False):
            risk += 10
            notes.append("TLS decryption errors and bypass-list modifications not alerted in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "tls_inspect_gateway": str(item.get("tls_inspect_gateway", "unknown")),
            "inspect_platform": str(item.get("inspect_platform", "unknown")),
            "high_risk_categories_decrypted": bool(item.get("high_risk_categories_decrypted", False)),
            "privacy_bypass_list_governed": bool(item.get("privacy_bypass_list_governed", False)),
            "quic_udp443_evasion_blocked": bool(item.get("quic_udp443_evasion_blocked", False)),
            "hsm_subca_no_cipher_downgrade": bool(item.get("hsm_subca_no_cipher_downgrade", False)),
            "decrypt_errors_bypasses_siem": bool(item.get("decrypt_errors_bypasses_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_outbound_tls_ssl_decryption_inspection_bypass_governance_auditor",
        "standards": ["NSA/CISA TLS Inspection Guidance", "NIST SP 800-52 Rev 2"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Outbound TLS 1.3 SSL-Decryption Inspection & Privacy-Bypass Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Inspection Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Gateway | Stack | High-Risk Dec | Gov Bypass | QUIC Control | HSM Sub-CA | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['tls_inspect_gateway']} | {r['inspect_platform']} | "
            f"{'Yes' if r['high_risk_categories_decrypted'] else 'No'} | "
            f"{'Yes' if r['privacy_bypass_list_governed'] else 'No'} | "
            f"{'Yes' if r['quic_udp443_evasion_blocked'] else 'No'} | "
            f"{'Yes' if r['hsm_subca_no_cipher_downgrade'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/tls-decrypt-inspection-bypass-gov/audit")
async def api_audit_tls_decrypt(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_tls_decrypt_inspection_gov(body.get("items"))


@router.post("/network/tls-decrypt-inspection-bypass-gov.md", response_class=PlainTextResponse)
async def md_audit_tls_decrypt(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_tls_decrypt_inspection_gov(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

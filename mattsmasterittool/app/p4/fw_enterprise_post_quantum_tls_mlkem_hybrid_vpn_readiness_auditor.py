"""Enterprise Post-Quantum (ML-KEM-768 Hybrid TLS 1.3 & IKEv2 PPK) Readiness Auditor.

Evaluates TLS gateways, ADCs and IPsec VPN concentrators for NIST FIPS 203
(X25519MLKEM768) hybrid TLS 1.3 key exchange, RFC 8784/9370 IKEv2 PPK against
Harvest-Now-Decrypt-Later (HNDL), cryptographic inventory of RSA/ECC certs,
PQC hardware readiness, and SIEM legacy-handshake alerting.
Aligned with NIST FIPS 203/204, NSA CNSA 2.0, and OMB M-23-02.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_PQC_NET = [
    ("crypto_perimeter", "Enterprise TLS gateway, ADC or IPsec VPN perimeter name", "text"),
    ("pqc_platform", "Perimeter Stack (Cloudflare/F5 ML-KEM-768, PAN-OS IKEv2 PPK, FortiGate PQC)", "text"),
    ("mlkem768_hybrid_tls13_on", "External TLS 1.3 VIPs negotiate X25519MLKEM768 hybrid post-quantum key exchange", "bool"),
    ("ikev2_ppk_rfc8784_active", "Site-to-site IPsec tunnels enforce RFC 8784/9370 IKEv2 PPK (HNDL defense)", "bool"),
    ("cbom_rsa_ecc_inventory_fresh", "Cryptographic Bill of Materials (CBOM) tracks every RSA/ECC cert & cipher endpoint", "bool"),
    ("pqc_hw_firmware_capable", "Firewall/ADC hardware & OS verified capable of FIPS 203/204 hybrid negotiation", "bool"),
    ("legacy_handshake_alerts_siem", "Non-PQC fallback handshakes and deprecated TLS/IKE negotiations logged to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified post-quantum TLS/IPsec network readiness findings", "text"),
]

_DEMO_PQC = [
    {
        "crypto_perimeter": "prod-edge-mlkem768-ikev2-ppk",
        "pqc_platform": "Cloudflare + F5 BIG-IP X25519MLKEM768 + PAN-OS IKEv2 PPK (RFC 8784)",
        "mlkem768_hybrid_tls13_on": True,
        "ikev2_ppk_rfc8784_active": True,
        "cbom_rsa_ecc_inventory_fresh": True,
        "pqc_hw_firmware_capable": True,
        "legacy_handshake_alerts_siem": True,
    },
    {
        "crypto_perimeter": "legacy-rsa2048-hndl-exposed",
        "pqc_platform": "Legacy VPN/ADC (RSA-2048 Only / No IKEv2 PPK / No CBOM)",
        "mlkem768_hybrid_tls13_on": False,
        "ikev2_ppk_rfc8784_active": False,
        "cbom_rsa_ecc_inventory_fresh": False,
        "pqc_hw_firmware_capable": False,
        "legacy_handshake_alerts_siem": False,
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


def audit_pqc_mlkem_tls_ikev2(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PQC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("mlkem768_hybrid_tls13_on", False):
            risk += 30
            notes.append("External TLS VIPs lack X25519MLKEM768 hybrid PQC key exchange (HNDL exposure)")
        if not item.get("ikev2_ppk_rfc8784_active", False):
            risk += 25
            notes.append("IPsec WAN tunnels lack RFC 8784/9370 IKEv2 PPK quantum-resistant layer")
        if not item.get("cbom_rsa_ecc_inventory_fresh", False):
            risk += 20
            notes.append("Missing Cryptographic Bill of Materials (CBOM) blocks CNSA 2.0 migration planning")
        if not item.get("pqc_hw_firmware_capable", False):
            risk += 15
            notes.append("Legacy gateway hardware/firmware cannot support NIST FIPS 203/204 PQC suites")
        if not item.get("legacy_handshake_alerts_siem", False):
            risk += 10
            notes.append("Non-PQC handshake downgrades not monitored in SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "crypto_perimeter": str(item.get("crypto_perimeter", "unknown")),
            "pqc_platform": str(item.get("pqc_platform", "unknown")),
            "mlkem768_hybrid_tls13_on": bool(item.get("mlkem768_hybrid_tls13_on", False)),
            "ikev2_ppk_rfc8784_active": bool(item.get("ikev2_ppk_rfc8784_active", False)),
            "cbom_rsa_ecc_inventory_fresh": bool(item.get("cbom_rsa_ecc_inventory_fresh", False)),
            "pqc_hw_firmware_capable": bool(item.get("pqc_hw_firmware_capable", False)),
            "legacy_handshake_alerts_siem": bool(item.get("legacy_handshake_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_post_quantum_tls_mlkem_hybrid_vpn_readiness_auditor",
        "standards": ["NIST FIPS 203/204", "NSA CNSA 2.0", "OMB M-23-02"],
        "total_perimeters": len(results),
        "critical_perimeters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Post-Quantum (ML-KEM-768 Hybrid TLS 1.3 & IKEv2 PPK) Readiness Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Perimeters Audited:** {report['total_perimeters']} ({report['critical_perimeters']} critical)",
        "",
        "| Perimeter | Platform | ML-KEM TLS | IKEv2 PPK | CBOM | PQC HW | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['crypto_perimeter']} | {r['pqc_platform']} | "
            f"{'Yes' if r['mlkem768_hybrid_tls13_on'] else 'No'} | "
            f"{'Yes' if r['ikev2_ppk_rfc8784_active'] else 'No'} | "
            f"{'Yes' if r['cbom_rsa_ecc_inventory_fresh'] else 'No'} | "
            f"{'Yes' if r['pqc_hw_firmware_capable'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/pqc-mlkem-tls-ikev2-readiness/audit")
async def api_audit_pqc_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_pqc_mlkem_tls_ikev2(body.get("items"))


@router.post("/network/pqc-mlkem-tls-ikev2-readiness.md", response_class=PlainTextResponse)
async def md_audit_pqc_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_pqc_mlkem_tls_ikev2(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

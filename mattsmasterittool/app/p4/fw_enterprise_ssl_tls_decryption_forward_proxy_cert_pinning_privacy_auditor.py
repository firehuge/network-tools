"""Enterprise Outbound TLS 1.3 Inspection (Forward Proxy / SSL Decrypt) Auditor.

Evaluates enterprise outbound SSL/TLS inspection gateways for active TLS 1.3/1.2
forward-proxy decryption on high-risk & uncategorized web categories, dedicated
HSM-backed short-lived subordinate inspection CA, strict HIPAA/financial/pinned
bypass lists, blocking of TLS 1.0/1.1 & untrusted/expired server certs, and
SIEM decrypt-bypass/cert-error alerting.
Aligned with NSA Managing Risk from Transport Layer Security Inspection & NIST.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_TLS_DECRYPT = [
    ("tls_inspection_tier", "Enterprise outbound SSL/TLS forward-proxy decryption gateway tier", "text"),
    ("decrypt_gateway_stack", "TLS Decrypt Stack (PAN-OS SSL Forward Proxy, Zscaler ZIA, FortiGate Deep Inspect)", "text"),
    ("tls13_highrisk_uncat_decrypted", "TLS 1.3/1.2 forward-proxy decryption active on uncategorized, dynamic-DNS & web egress", "bool"),
    ("dedicated_hsm_subca_used", "Dedicated short-lived subordinate inspection CA backed by HSM (never reusing root CA)", "bool"),
    ("hipaa_finance_pinned_bypassed", "Documented privacy bypass list excludes healthcare, banking & cert-pinned OS updates", "bool"),
    ("weak_tls_untrusted_cert_blocked", "Outbound TLS 1.0/1.1, expired, self-signed & untrusted-issuer server certs blocked", "bool"),
    ("decrypt_bypass_cert_err_siem", "Decryption bypasses, untrusted-cert blocks & ECH/QUIC downgrade attempts alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified outbound TLS 1.3 decryption & privacy-governance findings", "text"),
]

_DEMO_TLS_DEC = [
    {
        "tls_inspection_tier": "prod-panos-zscaler-tls13-hsm-subca",
        "decrypt_gateway_stack": "PAN-OS + Zscaler ZIA (TLS 1.3 Decrypt + HSM Sub-CA + Privacy Bypass + Block Weak TLS)",
        "tls13_highrisk_uncat_decrypted": True,
        "dedicated_hsm_subca_used": True,
        "hipaa_finance_pinned_bypassed": True,
        "weak_tls_untrusted_cert_blocked": True,
        "decrypt_bypass_cert_err_siem": True,
    },
    {
        "tls_inspection_tier": "legacy-no-tls-decrypt-blind-https",
        "decrypt_gateway_stack": "SNI-Only Inspection (0% TLS Decryption / Self-Signed Allowed / TLS 1.0 Permitted)",
        "tls13_highrisk_uncat_decrypted": False,
        "dedicated_hsm_subca_used": False,
        "hipaa_finance_pinned_bypassed": False,
        "weak_tls_untrusted_cert_blocked": False,
        "decrypt_bypass_cert_err_siem": False,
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


def audit_fw_outbound_tls_decrypt_privacy(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_TLS_DEC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tls13_highrisk_uncat_decrypted", False):
            risk += 30
            notes.append("Over 90% of malware & C2 uses HTTPS; SNI-only mode leaves IPS, AV & DLP completely blind")
        if not item.get("weak_tls_untrusted_cert_blocked", False):
            risk += 25
            notes.append("Allowing self-signed certs and TLS 1.0/1.1 permits Cobalt Strike default C2 certs & MITM downgrades")
        if not item.get("dedicated_hsm_subca_used", False):
            risk += 20
            notes.append("Software or shared root CA on a perimeter firewall creates catastrophic domain-wide MITM risk if breached")
        if not item.get("hipaa_finance_pinned_bypassed", False):
            risk += 15
            notes.append("Decrypting personal healthcare/banking traffic creates legal/privacy liability and breaks pinned updaters")
        if not item.get("decrypt_bypass_cert_err_siem", False):
            risk += 10
            notes.append("Untrusted-cert blocks and decryption-bypass anomalies not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "tls_inspection_tier": str(item.get("tls_inspection_tier", "unknown")),
            "decrypt_gateway_stack": str(item.get("decrypt_gateway_stack", "unknown")),
            "tls13_highrisk_uncat_decrypted": bool(item.get("tls13_highrisk_uncat_decrypted", False)),
            "dedicated_hsm_subca_used": bool(item.get("dedicated_hsm_subca_used", False)),
            "hipaa_finance_pinned_bypassed": bool(item.get("hipaa_finance_pinned_bypassed", False)),
            "weak_tls_untrusted_cert_blocked": bool(item.get("weak_tls_untrusted_cert_blocked", False)),
            "decrypt_bypass_cert_err_siem": bool(item.get("decrypt_bypass_cert_err_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_ssl_tls_decryption_forward_proxy_cert_pinning_privacy_auditor",
        "standards": ["NSA TLS Inspection Guidance", "NIST SP 800-52 Rev 2"],
        "total_tiers": len(results),
        "critical_tiers": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Outbound TLS 1.3 Inspection (Forward Proxy / SSL Decrypt) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Inspection Tiers Audited:** {report['total_tiers']} ({report['critical_tiers']} critical)",
        "",
        "| Inspection Tier | Stack | TLS 1.3 Dec | HSM Sub-CA | Privacy List | Block Weak | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['tls_inspection_tier']} | {r['decrypt_gateway_stack']} | "
            f"{'Yes' if r['tls13_highrisk_uncat_decrypted'] else 'No'} | "
            f"{'Yes' if r['dedicated_hsm_subca_used'] else 'No'} | "
            f"{'Yes' if r['hipaa_finance_pinned_bypassed'] else 'No'} | "
            f"{'Yes' if r['weak_tls_untrusted_cert_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/fw-outbound-tls-decrypt-privacy-sec/audit")
async def api_audit_tls_decrypt(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_fw_outbound_tls_decrypt_privacy(body.get("items"))


@router.post("/network/fw-outbound-tls-decrypt-privacy-sec.md", response_class=PlainTextResponse)
async def md_audit_tls_decrypt(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_fw_outbound_tls_decrypt_privacy(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

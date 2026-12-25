"""Enterprise ADC / Load Balancer HTTP Request-Smuggling, SSL Offload & Backend-mTLS Auditor.

Evaluates enterprise ADCs (F5 BIG-IP LTM/AWAF, Citrix NetScaler, HAProxy
Enterprise, AWS ALB/NLB) for strict HTTP/1.1+HTTP/2 parser normalization
blocking CL.TE/TE.CL smuggling, backend TLS/mTLS re-encryption, TLS 1.2+/1.3
VIP cipher hygiene, OOB-only management plane (no exposed iControl/Nitro),
and SIEM VIP-attack alerting.
Aligned with NIST SP 800-52 Rev 2, OWASP HTTP Request Smuggling & CISA KEV.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_ADC_LB = [
    ("adc_cluster", "Enterprise ADC / Load Balancer cluster or VIP tier name", "text"),
    ("adc_vendor", "ADC Platform (F5 BIG-IP TMOS, Citrix NetScaler, HAProxy Enterprise, AWS ALB)", "text"),
    ("http_smuggling_strict_parser", "Strict HTTP/1.1 & HTTP/2 parser normalization blocks CL.TE / TE.CL smuggling", "bool"),
    ("backend_reencrypt_tls_mtls", "Backend pool traffic re-encrypted with TLS 1.2+/mTLS (no cleartext HTTP offload)", "bool"),
    ("vip_tls12_13_strong_ciphers", "All external VIPs disable SSLv3/TLS 1.0/1.1 and weak CBC/RC4/3DES ciphers", "bool"),
    ("mgmt_icontrol_nitro_oob_only", "ADC management UI & iControl/Nitro API restricted to OOB (zero internet exposure)", "bool"),
    ("adc_waf_vip_alerts_siem", "VIP TLS downgrade attempts, smuggling blocks and pool flaps stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified ADC load balancer, HTTP smuggling & SSL-offload findings", "text"),
]

_DEMO_ADC = [
    {
        "adc_cluster": "prod-f5-bigip-ltm-awaf-ha",
        "adc_vendor": "F5 BIG-IP 17.5 HA (Strict HTTP Profile + Backend mTLS + OOB iControl)",
        "http_smuggling_strict_parser": True,
        "backend_reencrypt_tls_mtls": True,
        "vip_tls12_13_strong_ciphers": True,
        "mgmt_icontrol_nitro_oob_only": True,
        "adc_waf_vip_alerts_siem": True,
    },
    {
        "adc_cluster": "legacy-adc-exposed-mgmt-cleartext",
        "adc_vendor": "Legacy Load Balancer (TLS 1.0 VIP / Cleartext Pool / Public Mgmt API)",
        "http_smuggling_strict_parser": False,
        "backend_reencrypt_tls_mtls": False,
        "vip_tls12_13_strong_ciphers": False,
        "mgmt_icontrol_nitro_oob_only": False,
        "adc_waf_vip_alerts_siem": False,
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


def audit_adc_lb_smuggling_mtls(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_ADC
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("mgmt_icontrol_nitro_oob_only", False):
            risk += 30
            notes.append("ADC management portal/API reachable outside OOB (critical KEV RCE exposure)")
        if not item.get("http_smuggling_strict_parser", False):
            risk += 25
            notes.append("Permissive HTTP header parsing exposes backend apps to CL.TE/TE.CL request smuggling")
        if not item.get("vip_tls12_13_strong_ciphers", False):
            risk += 20
            notes.append("External VIPs accept deprecated TLS 1.0/1.1 or weak cipher suites")
        if not item.get("backend_reencrypt_tls_mtls", False):
            risk += 15
            notes.append("Cleartext HTTP between ADC and backend pool violates Zero Trust encryption-in-transit")
        if not item.get("adc_waf_vip_alerts_siem", False):
            risk += 10
            notes.append("ADC HTTP-smuggling blocks and VIP health alerts not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "adc_cluster": str(item.get("adc_cluster", "unknown")),
            "adc_vendor": str(item.get("adc_vendor", "unknown")),
            "http_smuggling_strict_parser": bool(item.get("http_smuggling_strict_parser", False)),
            "backend_reencrypt_tls_mtls": bool(item.get("backend_reencrypt_tls_mtls", False)),
            "vip_tls12_13_strong_ciphers": bool(item.get("vip_tls12_13_strong_ciphers", False)),
            "mgmt_icontrol_nitro_oob_only": bool(item.get("mgmt_icontrol_nitro_oob_only", False)),
            "adc_waf_vip_alerts_siem": bool(item.get("adc_waf_vip_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_adc_load_balancer_waf_http_smuggling_ssl_offload_auditor",
        "standards": ["NIST SP 800-52 Rev 2", "OWASP HTTP Request Smuggling", "CISA KEV ADC Hardening"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise ADC / Load Balancer HTTP Request-Smuggling, SSL Offload & mTLS Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **ADC Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| ADC Cluster | Vendor | Strict HTTP | Backend mTLS | TLS 1.2+ | OOB Mgmt | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['adc_cluster']} | {r['adc_vendor']} | "
            f"{'Yes' if r['http_smuggling_strict_parser'] else 'No'} | "
            f"{'Yes' if r['backend_reencrypt_tls_mtls'] else 'No'} | "
            f"{'Yes' if r['vip_tls12_13_strong_ciphers'] else 'No'} | "
            f"{'Yes' if r['mgmt_icontrol_nitro_oob_only'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/adc-lb-smuggling-ssl-mtls/audit")
async def api_audit_adc_lb(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_adc_lb_smuggling_mtls(body.get("items"))


@router.post("/network/adc-lb-smuggling-ssl-mtls.md", response_class=PlainTextResponse)
async def md_audit_adc_lb(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_adc_lb_smuggling_mtls(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

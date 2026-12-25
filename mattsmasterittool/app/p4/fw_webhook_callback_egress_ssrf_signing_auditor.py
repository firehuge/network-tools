"""Outbound Webhook & SaaS Callback Egress SSRF/Signing Auditor.

Evaluates outbound webhook dispatchers and egress proxies for DNS-rebinding
SSRF protection, HMAC-SHA256/mTLS payload signing, strict per-tenant FQDN
allowlists, mandatory TLS certificate verification, and anomaly alerting.
Aligned with OWASP API Security 2023 and NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_WEBHOOK_EGRESS = [
    ("webhook_gateway", "Outbound webhook proxy or dispatcher name", "text"),
    ("egress_tier", "Tier (Prod SaaS Callbacks, Payment Hooks, Dev)", "text"),
    ("dns_rebinding_ssrf_blocked", "Egress proxy blocks private/link-local IPs post-DNS resolution", "bool"),
    ("hmac_or_mtls_signed", "Outbound payloads signed with HMAC-SHA256 or mTLS", "bool"),
    ("fqdn_allowlist_enforced", "Strict per-tenant destination FQDN allowlist enforced", "bool"),
    ("strict_tls_cert_verified", "TLS 1.2+/1.3 certificate chain verification strictly enforced", "bool"),
    ("anomaly_rate_siem_alerts", "Webhook burst/failure anomalies alerted to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified outbound webhook egress findings", "text"),
]

_DEMO_WEBHOOKS = [
    {
        "webhook_gateway": "prod-smokescreen-webhook-proxy",
        "egress_tier": "Production SaaS Callbacks",
        "dns_rebinding_ssrf_blocked": True,
        "hmac_or_mtls_signed": True,
        "fqdn_allowlist_enforced": True,
        "strict_tls_cert_verified": True,
        "anomaly_rate_siem_alerts": True,
    },
    {
        "webhook_gateway": "legacy-direct-app-callbacks",
        "egress_tier": "Unfiltered App Egress",
        "dns_rebinding_ssrf_blocked": False,
        "hmac_or_mtls_signed": False,
        "fqdn_allowlist_enforced": False,
        "strict_tls_cert_verified": False,
        "anomaly_rate_siem_alerts": False,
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


def audit_webhook_egress_ssrf(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_WEBHOOKS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dns_rebinding_ssrf_blocked", False):
            risk += 30
            notes.append("Webhook egress lacks post-DNS private/link-local SSRF blocking")
        if not item.get("hmac_or_mtls_signed", False):
            risk += 20
            notes.append("Outbound webhooks lack HMAC-SHA256 or mTLS authenticity signing")
        if not item.get("fqdn_allowlist_enforced", False):
            risk += 20
            notes.append("Arbitrary user-supplied callback URLs allowed without FQDN allowlist")
        if not item.get("strict_tls_cert_verified", False):
            risk += 15
            notes.append("Outbound webhook client skips strict TLS certificate verification")
        if not item.get("anomaly_rate_siem_alerts", False):
            risk += 15
            notes.append("No SIEM alerting on webhook exfiltration bursts or failures")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "webhook_gateway": str(item.get("webhook_gateway", "unknown")),
            "egress_tier": str(item.get("egress_tier", "unknown")),
            "dns_rebinding_ssrf_blocked": bool(item.get("dns_rebinding_ssrf_blocked", False)),
            "hmac_or_mtls_signed": bool(item.get("hmac_or_mtls_signed", False)),
            "fqdn_allowlist_enforced": bool(item.get("fqdn_allowlist_enforced", False)),
            "strict_tls_cert_verified": bool(item.get("strict_tls_cert_verified", False)),
            "anomaly_rate_siem_alerts": bool(item.get("anomaly_rate_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_webhook_callback_egress_ssrf_signing_auditor",
        "standards": ["OWASP API Security 2023", "NIST SP 800-53 SC-7"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Outbound Webhook & SaaS Callback Egress SSRF/Signing Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Webhook Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Gateway | Tier | SSRF Block | HMAC/mTLS | FQDN List | Strict TLS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['webhook_gateway']} | {r['egress_tier']} | "
            f"{'Yes' if r['dns_rebinding_ssrf_blocked'] else 'No'} | "
            f"{'Yes' if r['hmac_or_mtls_signed'] else 'No'} | "
            f"{'Yes' if r['fqdn_allowlist_enforced'] else 'No'} | "
            f"{'Yes' if r['strict_tls_cert_verified'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/webhook-egress-ssrf-signing/audit")
async def api_audit_webhook_egress(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_webhook_egress_ssrf(body.get("items"))


@router.post("/network/webhook-egress-ssrf-signing.md", response_class=PlainTextResponse)
async def md_audit_webhook_egress(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_webhook_egress_ssrf(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

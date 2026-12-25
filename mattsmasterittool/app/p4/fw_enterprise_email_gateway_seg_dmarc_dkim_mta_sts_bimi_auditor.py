"""Enterprise Secure Email Gateway (SEG) DMARC p=reject, DKIM & MTA-STS Auditor.

Evaluates perimeter email gateways (Proofpoint, Mimecast, Defender/EOP, Cisco
ESA) for DMARC p=reject on 100% of active & parked domains, 2048-bit DKIM keys
+ valid SPF -all (<=10 lookups), enforced MTA-STS + TLS-RPT preventing SMTP
STARTTLS downgrade, inbound sandbox detonation + zero open relays, and SIEM.
Aligned with CISA BOD 18-01, RFC 7489 (DMARC), RFC 8461 (MTA-STS) & NIST.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SEG_DMARC = [
    ("email_domain_gateway", "Enterprise email domain portfolio or perimeter SEG cluster", "text"),
    ("seg_platform", "SEG Stack (Proofpoint, Mimecast, Microsoft EOP/Defender, Cisco ESA)", "text"),
    ("dmarc_p_reject_all_domains", "DMARC p=reject enforced on 100% of active and parked/non-sending corporate domains", "bool"),
    ("dkim_2048_spf_hardfail_valid", "2048-bit DKIM rotated annually and SPF -all stays within <=10 DNS lookup limit", "bool"),
    ("mta_sts_enforce_and_tlsrpt", "MTA-STS (mode: enforce) + TLS-RPT prevent SMTP STARTTLS downgrade/MITM attacks", "bool"),
    ("sandbox_detonation_no_open_relay", "Inbound URL/attachment sandboxing active and zero open SMTP relays exist", "bool"),
    ("spoof_tls_downgrade_siem", "DMARC RUA/RUF spoofing bursts and MTA-STS TLS failures stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Secure Email Gateway DMARC, DKIM & MTA-STS perimeter findings", "text"),
]

_DEMO_SEG = [
    {
        "email_domain_gateway": "prod-proofpoint-dmarc-reject-mtasts",
        "seg_platform": "Proofpoint SEG (DMARC p=reject + 2048b DKIM + MTA-STS Enforce + Sandbox)",
        "dmarc_p_reject_all_domains": True,
        "dkim_2048_spf_hardfail_valid": True,
        "mta_sts_enforce_and_tlsrpt": True,
        "sandbox_detonation_no_open_relay": True,
        "spoof_tls_downgrade_siem": True,
    },
    {
        "email_domain_gateway": "legacy-mail-pnone-1024dkim-no-mtasts",
        "seg_platform": "Legacy SMTP Relay (DMARC p=none / 14-Lookup Broken SPF / No MTA-STS)",
        "dmarc_p_reject_all_domains": False,
        "dkim_2048_spf_hardfail_valid": False,
        "mta_sts_enforce_and_tlsrpt": False,
        "sandbox_detonation_no_open_relay": False,
        "spoof_tls_downgrade_siem": False,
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


def audit_seg_dmarc_dkim_mtasts(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_SEG
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dmarc_p_reject_all_domains", False):
            risk += 30
            notes.append("DMARC p=none or missing on parked domains permits direct brand/executive BEC spoofing")
        if not item.get("sandbox_detonation_no_open_relay", False):
            risk += 25
            notes.append("Missing inbound attachment/URL sandboxing or open SMTP relay risks phishing/blocklisting")
        if not item.get("dkim_2048_spf_hardfail_valid", False):
            risk += 20
            notes.append("Weak 1024-bit DKIM or >10-lookup broken SPF undermines outbound email authentication")
        if not item.get("mta_sts_enforce_and_tlsrpt", False):
            risk += 15
            notes.append("Missing MTA-STS enforce leaves inter-domain SMTP vulnerable to cleartext STARTTLS stripping")
        if not item.get("spoof_tls_downgrade_siem", False):
            risk += 10
            notes.append("DMARC spoofing telemetry and TLS-RPT downgrade alerts not ingested by SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "email_domain_gateway": str(item.get("email_domain_gateway", "unknown")),
            "seg_platform": str(item.get("seg_platform", "unknown")),
            "dmarc_p_reject_all_domains": bool(item.get("dmarc_p_reject_all_domains", False)),
            "dkim_2048_spf_hardfail_valid": bool(item.get("dkim_2048_spf_hardfail_valid", False)),
            "mta_sts_enforce_and_tlsrpt": bool(item.get("mta_sts_enforce_and_tlsrpt", False)),
            "sandbox_detonation_no_open_relay": bool(item.get("sandbox_detonation_no_open_relay", False)),
            "spoof_tls_downgrade_siem": bool(item.get("spoof_tls_downgrade_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_email_gateway_seg_dmarc_dkim_mta_sts_bimi_auditor",
        "standards": ["CISA BOD 18-01", "RFC 7489 (DMARC)", "RFC 8461 (MTA-STS)"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Secure Email Gateway (SEG) DMARC p=reject, DKIM & MTA-STS Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Email Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Email Gateway | Platform | DMARC Reject | 2048b DKIM | MTA-STS | Sandbox | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['email_domain_gateway']} | {r['seg_platform']} | "
            f"{'Yes' if r['dmarc_p_reject_all_domains'] else 'No'} | "
            f"{'Yes' if r['dkim_2048_spf_hardfail_valid'] else 'No'} | "
            f"{'Yes' if r['mta_sts_enforce_and_tlsrpt'] else 'No'} | "
            f"{'Yes' if r['sandbox_detonation_no_open_relay'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/seg-dmarc-dkim-mtasts-perimeter/audit")
async def api_audit_seg_dmarc(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_seg_dmarc_dkim_mtasts(body.get("items"))


@router.post("/network/seg-dmarc-dkim-mtasts-perimeter.md", response_class=PlainTextResponse)
async def md_audit_seg_dmarc(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_seg_dmarc_dkim_mtasts(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

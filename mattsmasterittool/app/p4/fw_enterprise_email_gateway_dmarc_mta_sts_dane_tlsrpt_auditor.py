"""Enterprise Email Perimeter (DMARC p=reject, MTA-STS, DANE & TLS-RPT) Auditor.

Evaluates external mail gateways (Proofpoint, Mimecast, Exchange Online EOP,
Google Workspace) for DMARC p=reject (pct=100) + aligned 2048-bit DKIM + strict
SPF (-all, <=10 lookups), MTA-STS enforce + TLS-RPT, DANE TLSA over DNSSEC,
BEC/lookalike-domain defense, and SIEM DMARC/TLS-RPT ingestion.
Aligned with CISA BOD 18-01, RFC 7489 (DMARC), RFC 8461 (MTA-STS), RFC 7672 (DANE).
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_EMAIL_PERIM = [
    ("mail_domain", "Enterprise sending/receiving mail domain", "text"),
    ("seg_platform", "Mail Gateway (Proofpoint, Mimecast, Microsoft EOP, Google Workspace)", "text"),
    ("dmarc_reject_dkim_spf_strict", "DMARC p=reject (100%), aligned 2048-bit DKIM and strict SPF -all (<=10 lookups)", "bool"),
    ("mta_sts_enforce_tlsrpt", "MTA-STS policy published in enforce mode with active TLS-RPT reporting", "bool"),
    ("dane_tlsa_dnssec_mx", "DANE TLSA records published over DNSSEC-signed MX hostnames", "bool"),
    ("bec_lookalike_impersonation_on", "Inline SEG blocks executive impersonation, lookalike domains & malicious links", "bool"),
    ("dmarc_tlsrpt_ingested_siem", "DMARC aggregate/forensic reports and TLS-RPT downgrade alerts sent to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified email perimeter DMARC, MTA-STS & DANE findings", "text"),
]

_DEMO_MAIL = [
    {
        "mail_domain": "example.com",
        "seg_platform": "Proofpoint Enterprise + MTA-STS Enforce + DANE",
        "dmarc_reject_dkim_spf_strict": True,
        "mta_sts_enforce_tlsrpt": True,
        "dane_tlsa_dnssec_mx": True,
        "bec_lookalike_impersonation_on": True,
        "dmarc_tlsrpt_ingested_siem": True,
    },
    {
        "mail_domain": "subsidiary.example.net",
        "seg_platform": "Default SMTP Relay (DMARC p=none, No MTA-STS)",
        "dmarc_reject_dkim_spf_strict": False,
        "mta_sts_enforce_tlsrpt": False,
        "dane_tlsa_dnssec_mx": False,
        "bec_lookalike_impersonation_on": False,
        "dmarc_tlsrpt_ingested_siem": False,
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


def audit_email_perimeter_dmarc_mtasts(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MAIL
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("dmarc_reject_dkim_spf_strict", False):
            risk += 30
            notes.append("Domain lacks DMARC p=reject + 2048-bit DKIM + strict SPF (domain spoofing risk)")
        if not item.get("mta_sts_enforce_tlsrpt", False):
            risk += 20
            notes.append("Missing MTA-STS enforce policy or TLS-RPT (SMTP STARTTLS downgrade MITM risk)")
        if not item.get("dane_tlsa_dnssec_mx", False):
            risk += 15
            notes.append("No DANE TLSA records over DNSSEC pinning inbound MX TLS certificates")
        if not item.get("bec_lookalike_impersonation_on", False):
            risk += 20
            notes.append("Mail gateway lacks BEC executive-impersonation and lookalike-domain blocking")
        if not item.get("dmarc_tlsrpt_ingested_siem", False):
            risk += 15
            notes.append("DMARC spoofing spikes and TLS-RPT failures not ingested into SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mail_domain": str(item.get("mail_domain", "unknown")),
            "seg_platform": str(item.get("seg_platform", "unknown")),
            "dmarc_reject_dkim_spf_strict": bool(item.get("dmarc_reject_dkim_spf_strict", False)),
            "mta_sts_enforce_tlsrpt": bool(item.get("mta_sts_enforce_tlsrpt", False)),
            "dane_tlsa_dnssec_mx": bool(item.get("dane_tlsa_dnssec_mx", False)),
            "bec_lookalike_impersonation_on": bool(item.get("bec_lookalike_impersonation_on", False)),
            "dmarc_tlsrpt_ingested_siem": bool(item.get("dmarc_tlsrpt_ingested_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_email_gateway_dmarc_mta_sts_dane_tlsrpt_auditor",
        "standards": ["CISA BOD 18-01", "RFC 7489 (DMARC)", "RFC 8461 (MTA-STS)", "RFC 7672 (DANE)"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Email Perimeter (DMARC p=reject, MTA-STS, DANE & TLS-RPT) Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Mail Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Domain | SEG Platform | DMARC Reject | MTA-STS | DANE | BEC Guard | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mail_domain']} | {r['seg_platform']} | "
            f"{'Yes' if r['dmarc_reject_dkim_spf_strict'] else 'No'} | "
            f"{'Yes' if r['mta_sts_enforce_tlsrpt'] else 'No'} | "
            f"{'Yes' if r['dane_tlsa_dnssec_mx'] else 'No'} | "
            f"{'Yes' if r['bec_lookalike_impersonation_on'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/email-perimeter-dmarc-mtasts-dane/audit")
async def api_audit_email_perim(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_email_perimeter_dmarc_mtasts(body.get("items"))


@router.post("/network/email-perimeter-dmarc-mtasts-dane.md", response_class=PlainTextResponse)
async def md_audit_email_perim(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_email_perimeter_dmarc_mtasts(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""Email Security Gateway (SEG), STARTTLS/MTA-STS, DANE, DMARC & Open-Relay Auditor.

Evaluates perimeter mail gateways against CISA BOD 18-01 and NIST SP 800-177r1.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_EMAIL_GW = [
    ("domain_gateway", "Mail domain or SEG cluster identifier", "text"),
    ("dmarc_policy", "DMARC policy (reject/quarantine/none)", "enum"),
    ("mta_sts_enforced", "MTA-STS (RFC 8461) enforce mode & TLS 1.2+ enabled", "bool"),
    ("dane_tlsa_published", "DNSSEC-backed DANE TLSA record published", "bool"),
    ("open_relay_blocked", "External unauthenticated open-relay blocked", "bool"),
    ("dkim_key_bits", "DKIM signing key size in bits", "int"),
    ("score", "Email perimeter security score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified email gateway gaps", "list"),
]

_SAMPLE_EMAIL_GWS: list[dict[str, Any]] = [
    {
        "domain_gateway": "seg-primary.example.org",
        "dmarc_policy": "reject",
        "mta_sts_enforced": True,
        "dane_tlsa_published": True,
        "open_relay_blocked": True,
        "dkim_key_bits": 2048,
    },
    {
        "domain_gateway": "seg-partner.example.net",
        "dmarc_policy": "quarantine",
        "mta_sts_enforced": False,
        "dane_tlsa_published": False,
        "open_relay_blocked": True,
        "dkim_key_bits": 1024,
    },
    {
        "domain_gateway": "seg-legacy.example.com",
        "dmarc_policy": "none",
        "mta_sts_enforced": False,
        "dane_tlsa_published": False,
        "open_relay_blocked": False,
        "dkim_key_bits": 0,
    },
]


def audit_email_gateway(gateways: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = gateways if isinstance(gateways, list) and gateways else _SAMPLE_EMAIL_GWS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, g in enumerate(items):
        dg = str(g.get("domain_gateway") or f"seg-{idx + 1}.example.org")
        dmarc = str(g.get("dmarc_policy") or "none").lower()
        mta_sts = bool(g.get("mta_sts_enforced", False))
        dane = bool(g.get("dane_tlsa_published", False))
        relay_blk = bool(g.get("open_relay_blocked", True))
        dkim_bits = int(g.get("dkim_key_bits", 0))

        score = 100
        findings: list[str] = []

        if not relay_blk:
            score -= 45
            findings.append("Unauthenticated SMTP open relay detected (critical abuse & blocklist exposure)")
        if dmarc != "reject":
            score -= 30 if dmarc == "none" else 15
            findings.append(f"DMARC policy is {dmarc}; CISA BOD 18-01 requires p=reject")
        if not mta_sts:
            score -= 15
            findings.append("MTA-STS enforce mode disabled (STARTTLS downgrade risk)")
        if not dane:
            score -= 10
            findings.append("DANE TLSA record not published for cryptographic MX verification")
        if dkim_bits < 2048:
            score -= 15
            findings.append(f"DKIM key ({dkim_bits}-bit) below 2048-bit NIST SP 800-177r1 minimum")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "domain_gateway": dg,
                "dmarc_policy": dmarc,
                "mta_sts_enforced": mta_sts,
                "dane_tlsa_published": dane,
                "open_relay_blocked": relay_blk,
                "dkim_key_bits": dkim_bits,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "CISA BOD 18-01 / NIST SP 800-177r1",
        "gateways_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_email_gateway_md(report: dict[str, Any]) -> str:
    lines = [
        "# Email Security Gateway (SEG), STARTTLS/MTA-STS & DMARC Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Gateway | DMARC | MTA-STS | DANE | Relay Blocked | DKIM Bits | Score | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['domain_gateway']} | {r['dmarc_policy']} | {r['mta_sts_enforced']} | "
            f"{r['dane_tlsa_published']} | {r['open_relay_blocked']} | {r['dkim_key_bits']} | "
            f"{r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/email-gateway-smtp-tls-dmarc/audit")
async def api_audit_email_gateway(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_email_gateway(body.get("gateways")))


@router.post("/network/email-gateway-smtp-tls-dmarc/audit.md")
async def ui_audit_email_gateway_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_email_gateway_md(audit_email_gateway(body.get("gateways"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

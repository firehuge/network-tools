"""NGFW SSL/TLS Forward & Inbound Decryption Coverage, Privacy Bypass & Pinning Auditor.

Evaluates outbound/inbound TLS inspection policies across Palo Alto, FortiGate,
Check Point, and Zscaler against NIST SP 800-52r2 and CISA TIC 3.0.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_TLS_DECRYPT = [
    ("policy_id", "TLS decryption policy identifier", "text"),
    ("vendor", "NGFW/SSE vendor", "text"),
    ("outbound_coverage_pct", "Percentage of outbound HTTPS traffic inspected", "num"),
    ("privacy_bypass_configured", "HIPAA/PCI healthcare & financial bypass list enabled", "bool"),
    ("block_untrusted_expired_certs", "Untrusted & expired server certificates blocked", "bool"),
    ("quic_bypass_blocked", "UDP/443 QUIC fallback blocked to prevent inspection bypass", "bool"),
    ("resign_ca_key_bits", "Forward-trust re-signing CA key size in bits", "int"),
    ("score", "TLS decryption governance score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified TLS decryption gaps", "list"),
]

_SAMPLE_POLICIES: list[dict[str, Any]] = [
    {
        "policy_id": "tls-dec-corp-egress-01",
        "vendor": "PaloAlto",
        "outbound_coverage_pct": 88.5,
        "privacy_bypass_configured": True,
        "block_untrusted_expired_certs": True,
        "quic_bypass_blocked": True,
        "resign_ca_key_bits": 4096,
    },
    {
        "policy_id": "tls-dec-branch-02",
        "vendor": "FortiGate",
        "outbound_coverage_pct": 42.0,
        "privacy_bypass_configured": True,
        "block_untrusted_expired_certs": False,
        "quic_bypass_blocked": False,
        "resign_ca_key_bits": 2048,
    },
    {
        "policy_id": "tls-dec-legacy-03",
        "vendor": "CheckPoint",
        "outbound_coverage_pct": 0.0,
        "privacy_bypass_configured": False,
        "block_untrusted_expired_certs": False,
        "quic_bypass_blocked": False,
        "resign_ca_key_bits": 1024,
    },
]


def audit_tls_decryption(policies: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = policies if isinstance(policies, list) and policies else _SAMPLE_POLICIES
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, pol in enumerate(items):
        pid = str(pol.get("policy_id") or f"tls-dec-{idx + 1}")
        vendor = str(pol.get("vendor") or "unknown")
        coverage_pct = float(pol.get("outbound_coverage_pct", 0.0))
        priv_bypass = bool(pol.get("privacy_bypass_configured", False))
        block_bad = bool(pol.get("block_untrusted_expired_certs", False))
        quic_blk = bool(pol.get("quic_bypass_blocked", False))
        key_bits = int(pol.get("resign_ca_key_bits", 2048))

        score = 100
        findings: list[str] = []

        if coverage_pct < 70.0:
            score -= 35 if coverage_pct < 25.0 else 20
            findings.append(f"Outbound TLS inspection coverage ({coverage_pct:.1f}%) leaves C2/malware blind spots (TIC 3.0)")
        if not priv_bypass:
            score -= 20
            findings.append("Mandatory HIPAA/PCI healthcare & financial privacy bypass categories not configured")
        if not block_bad:
            score -= 20
            findings.append("Untrusted/expired upstream certificates are allowed instead of blocked")
        if not quic_blk:
            score -= 15
            findings.append("UDP/443 QUIC not blocked; browsers can bypass TCP/443 TLS inspection")
        if key_bits < 2048:
            score -= 25
            findings.append(f"Forward-trust CA key ({key_bits}-bit) below 2048-bit NIST SP 800-52r2 minimum")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "policy_id": pid,
                "vendor": vendor,
                "outbound_coverage_pct": round(coverage_pct, 1),
                "privacy_bypass_configured": priv_bypass,
                "block_untrusted_expired_certs": block_bad,
                "quic_bypass_blocked": quic_blk,
                "resign_ca_key_bits": key_bits,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NIST SP 800-52r2 / CISA TIC 3.0",
        "policies_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_tls_decryption_md(report: dict[str, Any]) -> str:
    lines = [
        "# NGFW SSL/TLS Decryption Coverage & Privacy Bypass Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Policy | Vendor | Coverage % | Privacy Bypass | Block Bad Certs | QUIC Blocked | CA Bits | Score | Status |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['policy_id']} | {r['vendor']} | {r['outbound_coverage_pct']}% | "
            f"{r['privacy_bypass_configured']} | {r['block_untrusted_expired_certs']} | "
            f"{r['quic_bypass_blocked']} | {r['resign_ca_key_bits']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ssl-tls-decryption-privacy/audit")
async def api_audit_tls_decryption(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_tls_decryption(body.get("policies")))


@router.post("/network/ssl-tls-decryption-privacy/audit.md")
async def ui_audit_tls_decryption_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_tls_decryption_md(audit_tls_decryption(body.get("policies"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

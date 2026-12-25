"""Guest Wi-Fi, BYOD Captive Portal & RFC 1918 Client-Isolation Auditor.

Evaluates guest/BYOD wireless and wired enclaves against PCI-DSS 4.0 Req 1.3 and NIST SC-7.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_GUEST_BYOD = [
    ("enclave_id", "Guest or BYOD SSID/VLAN enclave identifier", "text"),
    ("l2_client_isolation", "Client-to-client peer isolation enforced at AP/switch", "bool"),
    ("rfc1918_internal_blocked", "All RFC 1918 internal corporate routing blocked", "bool"),
    ("https_portal_24h_expiry", "HTTPS captive portal with sponsor/AUP <=24h session expiry", "bool"),
    ("outbound_smtp_smb_blocked", "Outbound TCP/25 SMTP and TCP/445 SMB blocked", "bool"),
    ("score", "Guest/BYOD isolation score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified guest/BYOD isolation gaps", "list"),
]

_SAMPLE_GUEST_ENCLAVES: list[dict[str, Any]] = [
    {
        "enclave_id": "ssid-hq-visitor-01",
        "l2_client_isolation": True,
        "rfc1918_internal_blocked": True,
        "https_portal_24h_expiry": True,
        "outbound_smtp_smb_blocked": True,
    },
    {
        "enclave_id": "ssid-conf-byod-02",
        "l2_client_isolation": True,
        "rfc1918_internal_blocked": True,
        "https_portal_24h_expiry": False,
        "outbound_smtp_smb_blocked": False,
    },
    {
        "enclave_id": "ssid-lobby-open-03",
        "l2_client_isolation": False,
        "rfc1918_internal_blocked": False,
        "https_portal_24h_expiry": False,
        "outbound_smtp_smb_blocked": False,
    },
]


def audit_guest_byod(enclaves: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = enclaves if isinstance(enclaves, list) and enclaves else _SAMPLE_GUEST_ENCLAVES
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, e in enumerate(items):
        eid = str(e.get("enclave_id") or f"guest-{idx + 1}")
        l2_iso = bool(e.get("l2_client_isolation", False))
        rfc_blk = bool(e.get("rfc1918_internal_blocked", False))
        portal = bool(e.get("https_portal_24h_expiry", False))
        egress_blk = bool(e.get("outbound_smtp_smb_blocked", False))

        score = 100
        findings: list[str] = []

        if not rfc_blk:
            score -= 40
            findings.append("Guest/BYOD enclave can route to RFC 1918 internal corporate networks (PCI-DSS Req 1.3)")
        if not l2_iso:
            score -= 25
            findings.append("L2 client-to-client isolation disabled (peer-to-peer lateral attack risk)")
        if not portal:
            score -= 15
            findings.append("Captive portal lacks HTTPS or <=24h sponsor/AUP session expiry")
        if not egress_blk:
            score -= 20
            findings.append("Outbound SMTP/25 or SMB/445 permitted from guest enclave (spam/ransomware risk)")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "enclave_id": eid,
                "l2_client_isolation": l2_iso,
                "rfc1918_internal_blocked": rfc_blk,
                "https_portal_24h_expiry": portal,
                "outbound_smtp_smb_blocked": egress_blk,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "PCI-DSS 4.0 Req 1.3 / NIST SC-7",
        "enclaves_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_guest_byod_md(report: dict[str, Any]) -> str:
    lines = [
        "# Guest Wi-Fi, BYOD Captive Portal & RFC 1918 Isolation Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Enclave | L2 Isolation | RFC 1918 Blocked | HTTPS Portal <=24h | SMTP/SMB Blocked | Score | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['enclave_id']} | {r['l2_client_isolation']} | {r['rfc1918_internal_blocked']} | "
            f"{r['https_portal_24h_expiry']} | {r['outbound_smtp_smb_blocked']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/guest-byod-captive-isolation/audit")
async def api_audit_guest_byod(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_guest_byod(body.get("enclaves")))


@router.post("/network/guest-byod-captive-isolation/audit.md")
async def ui_audit_guest_byod_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_guest_byod_md(audit_guest_byod(body.get("enclaves"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

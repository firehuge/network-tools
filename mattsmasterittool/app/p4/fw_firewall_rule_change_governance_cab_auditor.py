"""Firewall Rule Change Governance, Ticket Traceability, SoD & Emergency Exception Auditor.

Evaluates firewall policy pushes against PCI-DSS 4.0 Req 1.2 and NIST CM-3.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_FW_CAB = [
    ("change_id", "Firewall change batch or device-group identifier", "text"),
    ("itsm_ticket_linked", "Approved ITSM/CAB change ticket linked to rule push", "bool"),
    ("sod_enforced", "Requester and implementer are distinct identities (SoD)", "bool"),
    ("temp_exceptions_expiring", "All temporary/emergency rules carry enforced expiry dates", "bool"),
    ("prechange_risk_gate_passed", "Automated pre-change risky-rule check passed before commit", "bool"),
    ("score", "Firewall change governance score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified change governance gaps", "list"),
]

_SAMPLE_CHANGES: list[dict[str, Any]] = [
    {
        "change_id": "chg-panorama-prod-01",
        "itsm_ticket_linked": True,
        "sod_enforced": True,
        "temp_exceptions_expiring": True,
        "prechange_risk_gate_passed": True,
    },
    {
        "change_id": "chg-fortimgr-dmz-02",
        "itsm_ticket_linked": True,
        "sod_enforced": False,
        "temp_exceptions_expiring": True,
        "prechange_risk_gate_passed": False,
    },
    {
        "change_id": "chg-adhoc-edge-03",
        "itsm_ticket_linked": False,
        "sod_enforced": False,
        "temp_exceptions_expiring": False,
        "prechange_risk_gate_passed": False,
    },
]


def audit_fw_change_governance(changes: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = changes if isinstance(changes, list) and changes else _SAMPLE_CHANGES
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, c in enumerate(items):
        cid = str(c.get("change_id") or f"chg-{idx + 1}")
        ticket = bool(c.get("itsm_ticket_linked", False))
        sod = bool(c.get("sod_enforced", False))
        exp = bool(c.get("temp_exceptions_expiring", False))
        gate = bool(c.get("prechange_risk_gate_passed", False))

        score = 100
        findings: list[str] = []

        if not ticket:
            score -= 35
            findings.append("Firewall rule commit lacks linked ITSM/CAB change ticket (PCI-DSS 4.0 Req 1.2)")
        if not sod:
            score -= 25
            findings.append("Separation-of-Duties violation: requester self-approved/pushed firewall change")
        if not exp:
            score -= 20
            findings.append("Temporary/emergency firewall exceptions lack enforced expiration dates")
        if not gate:
            score -= 20
            findings.append("Pre-change automated blast-radius / risky-port risk gate bypassed")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "change_id": cid,
                "itsm_ticket_linked": ticket,
                "sod_enforced": sod,
                "temp_exceptions_expiring": exp,
                "prechange_risk_gate_passed": gate,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "PCI-DSS 4.0 Req 1.2 / NIST CM-3",
        "changes_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_fw_change_governance_md(report: dict[str, Any]) -> str:
    lines = [
        "# Firewall Rule Change Governance, Ticket Traceability & SoD Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Change Batch | ITSM Ticket | SoD Enforced | Temp Expiry | Pre-Change Gate | Score | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['change_id']} | {r['itsm_ticket_linked']} | {r['sod_enforced']} | "
            f"{r['temp_exceptions_expiring']} | {r['prechange_risk_gate_passed']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/firewall-change-governance-cab/audit")
async def api_audit_fw_change_governance(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_fw_change_governance(body.get("changes")))


@router.post("/network/firewall-change-governance-cab/audit.md")
async def ui_audit_fw_change_governance_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_fw_change_governance_md(audit_fw_change_governance(body.get("changes"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

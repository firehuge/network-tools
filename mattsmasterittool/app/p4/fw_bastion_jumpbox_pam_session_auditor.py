"""Network Bastion, Jumpbox & Privileged Session Recording (PAM) Boundary Auditor.

Evaluates administrative ingress boundaries (CyberArk PSM, BeyondTrust,
Teleport, AWS SSM, Boundary) against NIST AC-6 and PCI-DSS 4.0 Req 8.3.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_BASTION_PAM = [
    ("bastion_id", "Bastion or PAM gateway identifier", "text"),
    ("direct_internet_ssh_rdp_blocked", "Direct internet SSH/RDP to internal hosts blocked", "bool"),
    ("jit_ephemeral_creds", "Just-In-Time (JIT) ephemeral admin credentials enforced", "bool"),
    ("session_recording_immutable", "Full keystroke/video session recording stored immutably", "bool"),
    ("dual_control_breakglass", "Dual-control approval required for break-glass admin access", "bool"),
    ("score", "Bastion/PAM boundary score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified bastion/PAM boundary gaps", "list"),
]

_SAMPLE_BASTIONS: list[dict[str, Any]] = [
    {
        "bastion_id": "pam-prod-teleport-01",
        "direct_internet_ssh_rdp_blocked": True,
        "jit_ephemeral_creds": True,
        "session_recording_immutable": True,
        "dual_control_breakglass": True,
    },
    {
        "bastion_id": "jump-stage-ssm-02",
        "direct_internet_ssh_rdp_blocked": True,
        "jit_ephemeral_creds": False,
        "session_recording_immutable": True,
        "dual_control_breakglass": False,
    },
    {
        "bastion_id": "jump-legacy-rdp-03",
        "direct_internet_ssh_rdp_blocked": False,
        "jit_ephemeral_creds": False,
        "session_recording_immutable": False,
        "dual_control_breakglass": False,
    },
]


def audit_bastion_pam(bastions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = bastions if isinstance(bastions, list) and bastions else _SAMPLE_BASTIONS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, b in enumerate(items):
        bid = str(b.get("bastion_id") or f"bastion-{idx + 1}")
        no_direct = bool(b.get("direct_internet_ssh_rdp_blocked", False))
        jit = bool(b.get("jit_ephemeral_creds", False))
        rec = bool(b.get("session_recording_immutable", False))
        dual = bool(b.get("dual_control_breakglass", False))

        score = 100
        findings: list[str] = []

        if not no_direct:
            score -= 40
            findings.append("Direct internet-facing SSH/RDP exposed without PAM/bastion mediation")
        if not jit:
            score -= 20
            findings.append("Standing static admin credentials in use instead of JIT ephemeral certs/tokens")
        if not rec:
            score -= 25
            findings.append("Immutable privileged session recording disabled (PCI-DSS 4.0 / NIST AU-2 gap)")
        if not dual:
            score -= 15
            findings.append("Break-glass privileged access lacks dual-control approval")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "bastion_id": bid,
                "direct_internet_ssh_rdp_blocked": no_direct,
                "jit_ephemeral_creds": jit,
                "session_recording_immutable": rec,
                "dual_control_breakglass": dual,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NIST AC-6 / PCI-DSS 4.0 Req 8.3",
        "bastions_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_bastion_pam_md(report: dict[str, Any]) -> str:
    lines = [
        "# Network Bastion, Jumpbox & Privileged Session Recording (PAM) Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Bastion | Direct SSH/RDP Blocked | JIT Creds | Immutable Recording | Dual Break-Glass | Score | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['bastion_id']} | {r['direct_internet_ssh_rdp_blocked']} | {r['jit_ephemeral_creds']} | "
            f"{r['session_recording_immutable']} | {r['dual_control_breakglass']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/bastion-jumpbox-pam-session/audit")
async def api_audit_bastion_pam(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_bastion_pam(body.get("bastions")))


@router.post("/network/bastion-jumpbox-pam-session/audit.md")
async def ui_audit_bastion_pam_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_bastion_pam_md(audit_bastion_pam(body.get("bastions"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

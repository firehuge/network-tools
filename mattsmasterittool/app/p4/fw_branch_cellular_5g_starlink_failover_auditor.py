"""Branch LTE/5G Cellular & LEO Satellite (Starlink) Backup WAN Security & Failover Auditor.

Evaluates secondary cellular and LEO satellite uplinks against NIST CP-8 and SC-8.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_BACKUP_WAN = [
    ("branch_id", "Branch or remote site identifier", "text"),
    ("backup_medium", "Backup transport (5G-LTE/LEO-Satellite/Dual-Cellular)", "enum"),
    ("overlay_ipsec_enforced", "All backup WAN traffic forced through encrypted IPsec/WireGuard overlay", "bool"),
    ("private_apn_sim_locked", "Private APN / SIM IMEI lock or dish bypass-mode security enforced", "bool"),
    ("failover_drill_days_ago", "Days since last verified <60s automated failover drill", "int"),
    ("score", "Backup WAN security & resilience score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified backup WAN gaps", "list"),
]

_SAMPLE_BRANCHES: list[dict[str, Any]] = [
    {
        "branch_id": "site-regional-hub-01",
        "backup_medium": "5G-LTE",
        "overlay_ipsec_enforced": True,
        "private_apn_sim_locked": True,
        "failover_drill_days_ago": 35,
    },
    {
        "branch_id": "site-field-ops-02",
        "backup_medium": "LEO-Satellite",
        "overlay_ipsec_enforced": True,
        "private_apn_sim_locked": False,
        "failover_drill_days_ago": 140,
    },
    {
        "branch_id": "site-remote-yard-03",
        "backup_medium": "5G-LTE",
        "overlay_ipsec_enforced": False,
        "private_apn_sim_locked": False,
        "failover_drill_days_ago": 400,
    },
]


def audit_backup_wan(branches: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = branches if isinstance(branches, list) and branches else _SAMPLE_BRANCHES
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, b in enumerate(items):
        bid = str(b.get("branch_id") or f"branch-{idx + 1}")
        med = str(b.get("backup_medium") or "5G-LTE")
        overlay = bool(b.get("overlay_ipsec_enforced", False))
        sim_lock = bool(b.get("private_apn_sim_locked", False))
        drill_d = int(b.get("failover_drill_days_ago", 999))

        score = 100
        findings: list[str] = []

        if not overlay:
            score -= 45
            findings.append("Backup cellular/satellite WAN breaks out unencrypted without IPsec/WireGuard overlay")
        if not sim_lock:
            score -= 20
            findings.append("Cellular SIM/IMEI lock or satellite bypass-mode hardening not configured")
        if drill_d > 90:
            score -= 25 if drill_d > 180 else 15
            findings.append(f"Last failover drill was {drill_d} days ago (exceeds 90-day NIST CP-8 target)")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "branch_id": bid,
                "backup_medium": med,
                "overlay_ipsec_enforced": overlay,
                "private_apn_sim_locked": sim_lock,
                "failover_drill_days_ago": drill_d,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NIST CP-8 / SC-8",
        "branches_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_backup_wan_md(report: dict[str, Any]) -> str:
    lines = [
        "# Branch 5G/LTE & LEO Satellite Backup WAN Security & Failover Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Branch | Medium | IPsec Overlay | APN/SIM Lock | Drill Age (d) | Score | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['branch_id']} | {r['backup_medium']} | {r['overlay_ipsec_enforced']} | "
            f"{r['private_apn_sim_locked']} | {r['failover_drill_days_ago']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/branch-cellular-starlink-failover/audit")
async def api_audit_backup_wan(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_backup_wan(body.get("branches")))


@router.post("/network/branch-cellular-starlink-failover/audit.md")
async def ui_audit_backup_wan_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_backup_wan_md(audit_backup_wan(body.get("branches"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

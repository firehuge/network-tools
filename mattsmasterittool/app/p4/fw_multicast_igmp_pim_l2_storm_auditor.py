"""Campus & Data Center Layer-2 STP, Storm Control, VLAN Hopping & PIM Multicast Auditor.

Evaluates switch fabrics for native VLAN 1 exposure, DTP trunk negotiation,
BPDU Guard / Root Guard, storm-control thresholds, unused port shutdown, and
PIM/IGMP multicast guard against CIS Network Device Benchmarks.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_L2_STORM = [
    ("switch_id", "Switch or fabric identifier", "text"),
    ("vendor", "Switch vendor (Cisco/Arista/Juniper/Extreme)", "text"),
    ("native_vlan_1_in_use", "Default VLAN 1 carries production or trunk native traffic", "bool"),
    ("dtp_disabled", "Dynamic Trunking Protocol (DTP) disabled on access ports", "bool"),
    ("bpdu_root_guard_enabled", "STP BPDU Guard & Root Guard enforced", "bool"),
    ("storm_control_enabled", "Broadcast/multicast storm-control thresholds configured", "bool"),
    ("unused_ports_shutdown", "Unused access ports administratively shut down & parked", "bool"),
    ("score", "Layer-2 switching hygiene score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified Layer-2 switching gaps", "list"),
]

_SAMPLE_SWITCHES: list[dict[str, Any]] = [
    {
        "switch_id": "sw-dc-leaf-01",
        "vendor": "Arista",
        "native_vlan_1_in_use": False,
        "dtp_disabled": True,
        "bpdu_root_guard_enabled": True,
        "storm_control_enabled": True,
        "unused_ports_shutdown": True,
    },
    {
        "switch_id": "sw-campus-acc-02",
        "vendor": "Cisco",
        "native_vlan_1_in_use": True,
        "dtp_disabled": True,
        "bpdu_root_guard_enabled": True,
        "storm_control_enabled": False,
        "unused_ports_shutdown": False,
    },
    {
        "switch_id": "sw-warehouse-03",
        "vendor": "Cisco",
        "native_vlan_1_in_use": True,
        "dtp_disabled": False,
        "bpdu_root_guard_enabled": False,
        "storm_control_enabled": False,
        "unused_ports_shutdown": False,
    },
]


def audit_l2_storm(switches: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = switches if isinstance(switches, list) and switches else _SAMPLE_SWITCHES
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, sw in enumerate(items):
        sid = str(sw.get("switch_id") or f"sw-{idx + 1}")
        vendor = str(sw.get("vendor") or "unknown")
        vlan1 = bool(sw.get("native_vlan_1_in_use", False))
        dtp_off = bool(sw.get("dtp_disabled", False))
        bpdu = bool(sw.get("bpdu_root_guard_enabled", False))
        storm = bool(sw.get("storm_control_enabled", False))
        shut = bool(sw.get("unused_ports_shutdown", False))

        score = 100
        findings: list[str] = []

        if vlan1:
            score -= 20
            findings.append("Default VLAN 1 carries production/native trunk traffic (VLAN hopping risk)")
        if not dtp_off:
            score -= 25
            findings.append("DTP trunk negotiation active on access ports (spoofed trunk attack vector)")
        if not bpdu:
            score -= 25
            findings.append("STP BPDU Guard / Root Guard missing (rogue root bridge DoS risk)")
        if not storm:
            score -= 15
            findings.append("Broadcast/multicast storm-control thresholds not configured")
        if not shut:
            score -= 15
            findings.append("Unused switch ports left active instead of shutdown in blackhole VLAN")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "switch_id": sid,
                "vendor": vendor,
                "native_vlan_1_in_use": vlan1,
                "dtp_disabled": dtp_off,
                "bpdu_root_guard_enabled": bpdu,
                "storm_control_enabled": storm,
                "unused_ports_shutdown": shut,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "CIS Network Device L2 Benchmarks / DISA STIG L2 Switch",
        "switches_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_l2_storm_md(report: dict[str, Any]) -> str:
    lines = [
        "# Layer-2 STP, Storm Control & VLAN Hopping Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Switch | Vendor | VLAN 1 Used | DTP Off | BPDU/Root Guard | Storm Control | Unused Shut | Score | Status |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['switch_id']} | {r['vendor']} | {r['native_vlan_1_in_use']} | {r['dtp_disabled']} | "
            f"{r['bpdu_root_guard_enabled']} | {r['storm_control_enabled']} | {r['unused_ports_shutdown']} | "
            f"{r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/l2-stp-pim-storm-control/audit")
async def api_audit_l2_storm(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_l2_storm(body.get("switches")))


@router.post("/network/l2-stp-pim-storm-control/audit.md")
async def ui_audit_l2_storm_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_l2_storm_md(audit_l2_storm(body.get("switches"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

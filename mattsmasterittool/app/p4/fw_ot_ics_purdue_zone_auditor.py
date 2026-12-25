"""OT / ICS Purdue Model (IEC 62443 / NIST SP 800-82r3) Zone & Conduit Auditor.

Audits IT/OT firewall conduits for Purdue Model violations:
- Direct Enterprise IT (Level 4/5) -> Control/PLC (Level 0/1/2) paths bypassing Level 3.5 IDMZ
- Uninspected ICS protocols (Modbus, DNP3, S7comm, OPC-UA, BACnet, EtherNet/IP) lacking DPI/unidirectional gateway
- Remote/vendor OT access without MFA jump-host mediation.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

ICS_PROTOCOLS = {"modbus", "dnp3", "s7comm", "opc-ua", "opcua", "bacnet", "ethernet/ip", "iec104"}

COLS_OT_PURDUE = [
    ("conduits_evaluated", "Total IT/OT firewall conduits audited", "int"),
    ("purdue_score", "IEC 62443 / NIST SP 800-82r3 Purdue compliance score (0-100)", "int"),
    ("idmz_bypass_violations", "Direct IT -> Level 0/1/2 OT conduits bypassing Level 3.5 IDMZ", "int"),
    ("uninspected_ics_protocols", "ICS protocol conduits lacking deep-packet inspection or data diode", "int"),
    ("unmediated_remote_access", "Remote OT conduits lacking MFA jump-host mediation", "int"),
    ("iec62443_ready", "True when purdue_score >= 85 and zero IDMZ bypass violations", "bool"),
]


def audit_ot_purdue_conduits(conduits: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(conduits or [])
    findings: list[dict[str, Any]] = []
    idmz_bypass = 0
    uninspected_ics = 0
    no_mfa_jump = 0
    penalties = 0

    for c in items:
        cid = str(c.get("id", "conduit-unknown"))
        src_lvl = float(c.get("src_level", 4))
        dst_lvl = float(c.get("dst_level", 2))
        proto = str(c.get("protocol", "tcp")).strip().lower()
        via_idmz = bool(c.get("via_idmz", False))
        dpi = bool(c.get("uni_directional_or_dpi", False))
        mfa_jump = bool(c.get("mfa_jump_host", False))

        issues: list[str] = []
        sev = "low"

        if src_lvl >= 4.0 and dst_lvl <= 2.5 and not via_idmz:
            idmz_bypass += 1
            penalties += 35
            sev = "critical"
            issues.append(f"Direct IT Level {src_lvl} -> OT Level {dst_lvl} conduit bypasses Level 3.5 Industrial DMZ")

        if proto in ICS_PROTOCOLS and not dpi:
            uninspected_ics += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append(f"ICS protocol '{proto}' lacks ICS-aware DPI or unidirectional gateway")

        if src_lvl >= 4.0 and dst_lvl <= 3.0 and not mfa_jump:
            no_mfa_jump += 1
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append("IT-to-OT access lacks MFA bastion/jump-host mediation")

        if issues:
            findings.append({"conduit": cid, "path": f"L{src_lvl} -> L{dst_lvl} ({proto})", "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "conduits_evaluated": len(items),
        "purdue_score": score,
        "idmz_bypass_violations": idmz_bypass,
        "uninspected_ics_protocols": uninspected_ics,
        "unmediated_remote_access": no_mfa_jump,
        "iec62443_ready": score >= 85 and idmz_bypass == 0,
        "findings": findings,
    }


def render_ot_purdue_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# OT / ICS Purdue Model Zone & Conduit Audit (IEC 62443 / NIST SP 800-82r3)",
        f"- **Conduits Audited:** `{res['conduits_evaluated']}` | **Purdue Score:** `{res['purdue_score']}/100` (IEC 62443 Ready: `{res['iec62443_ready']}`)",
        f"- **IDMZ Bypasses:** `{res['idmz_bypass_violations']}` | **Uninspected ICS Protocols:** `{res['uninspected_ics_protocols']}` | **Unmediated Remote Access:** `{res['unmediated_remote_access']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['conduit']}`** `{f['path']}`: {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ot-ics-purdue-zone/audit")
async def api_audit_ot_purdue(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_ot_purdue_conduits(body.get("conduits"))
    return JSONResponse(res)


@router.post("/network/ot-ics-purdue-zone/audit.md")
async def ui_audit_ot_purdue_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_ot_purdue_conduits(body.get("conduits"))
    return PlainTextResponse(render_ot_purdue_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

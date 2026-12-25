"""WAN MPLS, Dark Fiber & Data Center Interconnect (DCI) MACsec / IPsec Link Encryption Auditor.

Evaluates inter-site WAN/DCI circuits for L2 MACsec (802.1AE AES-GCM-256) or
L3 IPsec IKEv2 GCM-256 encryption, <=24h key rotation, and carrier diversity
against NSA CSfC, FIPS 140-3, and NIST SC-8.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_WAN_MACSEC = [
    ("circuit_id", "WAN/DCI circuit identifier", "text"),
    ("link_type", "Circuit type (dark_fiber/dci/mpls/wavelength)", "enum"),
    ("encryption_mode", "Transit encryption (MACsec-GCM-256/IPsec-IKEv2-GCM256/none)", "enum"),
    ("key_rotation_hours", "Automatic MKA/IKE key rekey interval in hours", "int"),
    ("carrier_diverse_dual_homed", "Physically diverse dual-carrier redundancy verified", "bool"),
    ("score", "WAN/DCI link encryption score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified WAN/DCI link encryption gaps", "list"),
]

_SAMPLE_CIRCUITS: list[dict[str, Any]] = [
    {
        "circuit_id": "dci-dc1-dc2-wave-01",
        "link_type": "dark_fiber",
        "encryption_mode": "MACsec-GCM-256",
        "key_rotation_hours": 12,
        "carrier_diverse_dual_homed": True,
    },
    {
        "circuit_id": "mpls-core-branch-02",
        "link_type": "mpls",
        "encryption_mode": "IPsec-IKEv2-GCM256",
        "key_rotation_hours": 72,
        "carrier_diverse_dual_homed": False,
    },
    {
        "circuit_id": "dci-legacy-unenc-03",
        "link_type": "dci",
        "encryption_mode": "none",
        "key_rotation_hours": 0,
        "carrier_diverse_dual_homed": False,
    },
]


def audit_wan_macsec(circuits: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = circuits if isinstance(circuits, list) and circuits else _SAMPLE_CIRCUITS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, c in enumerate(items):
        cid = str(c.get("circuit_id") or f"ckt-{idx + 1}")
        ltype = str(c.get("link_type") or "mpls")
        enc = str(c.get("encryption_mode") or "none")
        rot_h = int(c.get("key_rotation_hours", 0))
        diverse = bool(c.get("carrier_diverse_dual_homed", False))

        score = 100
        findings: list[str] = []

        if enc.lower() in {"none", ""}:
            score -= 55
            findings.append(f"Cleartext {ltype} circuit transmits inter-site data unencrypted (NIST SC-8 / CSfC)")
        elif rot_h == 0 or rot_h > 24:
            score -= 15
            findings.append(f"MKA/IKE key rotation interval ({rot_h}h) exceeds 24h FIPS 140-3 hygiene target")
        if not diverse:
            score -= 20
            findings.append("Single-carrier path without physically diverse backup circuit (availability SPOF)")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "circuit_id": cid,
                "link_type": ltype,
                "encryption_mode": enc,
                "key_rotation_hours": rot_h,
                "carrier_diverse_dual_homed": diverse,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "NSA CSfC / FIPS 140-3 / NIST SC-8",
        "circuits_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_wan_macsec_md(report: dict[str, Any]) -> str:
    lines = [
        "# WAN MPLS, Dark Fiber & DCI MACsec / IPsec Link Encryption Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Circuit | Type | Encryption | Rekey (h) | Carrier Diverse | Score | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['circuit_id']} | {r['link_type']} | {r['encryption_mode']} | "
            f"{r['key_rotation_hours']} | {r['carrier_diverse_dual_homed']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/wan-mpls-macsec-encryption/audit")
async def api_audit_wan_macsec(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_wan_macsec(body.get("circuits")))


@router.post("/network/wan-mpls-macsec-encryption/audit.md")
async def ui_audit_wan_macsec_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_wan_macsec_md(audit_wan_macsec(body.get("circuits"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

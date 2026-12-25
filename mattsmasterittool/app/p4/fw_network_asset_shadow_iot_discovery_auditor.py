"""Unmanaged Asset, Shadow IoT/OT & Rogue Gateway Discovery Auditor.

Evaluates network zones for rogue NAT routers/APs, unprofiled IoT/BAS devices
on corporate/CUI VLANs, and auto-quarantine enforcement against CISA BOD 23-01
and NIST CM-8.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_SHADOW_IOT = [
    ("zone_id", "Network zone or site identifier", "text"),
    ("unmanaged_device_count", "Unclassified or shadow IoT/OT endpoints detected", "int"),
    ("rogue_nat_ap_detected", "Unauthorized NAT router or rogue Wi-Fi AP detected", "bool"),
    ("iot_isolated_dedicated_vlan", "IoT/BAS devices isolated in dedicated non-routable VLAN", "bool"),
    ("auto_quarantine_enabled", "Unknown MAC/fingerprint devices auto-quarantined", "bool"),
    ("score", "Asset visibility & shadow IoT containment score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified unmanaged asset gaps", "list"),
]

_SAMPLE_ZONES: list[dict[str, Any]] = [
    {
        "zone_id": "site-hq-cui-zone-01",
        "unmanaged_device_count": 0,
        "rogue_nat_ap_detected": False,
        "iot_isolated_dedicated_vlan": True,
        "auto_quarantine_enabled": True,
    },
    {
        "zone_id": "site-campus-bldg3-02",
        "unmanaged_device_count": 6,
        "rogue_nat_ap_detected": False,
        "iot_isolated_dedicated_vlan": True,
        "auto_quarantine_enabled": False,
    },
    {
        "zone_id": "site-remote-depot-03",
        "unmanaged_device_count": 29,
        "rogue_nat_ap_detected": True,
        "iot_isolated_dedicated_vlan": False,
        "auto_quarantine_enabled": False,
    },
]


def audit_shadow_iot(zones: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = zones if isinstance(zones, list) and zones else _SAMPLE_ZONES
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, z in enumerate(items):
        zid = str(z.get("zone_id") or f"zone-{idx + 1}")
        unmanaged = int(z.get("unmanaged_device_count", 0))
        rogue = bool(z.get("rogue_nat_ap_detected", False))
        isolated = bool(z.get("iot_isolated_dedicated_vlan", False))
        quarantine = bool(z.get("auto_quarantine_enabled", False))

        score = 100
        findings: list[str] = []

        if unmanaged > 0:
            score -= min(30, unmanaged * 3)
            findings.append(f"{unmanaged} unmanaged/shadow IoT endpoint(s) discovered (CISA BOD 23-01 / CM-8)")
        if rogue:
            score -= 35
            findings.append("Unauthorized NAT router or rogue wireless AP detected on corporate switchport")
        if not isolated:
            score -= 25
            findings.append("IoT/building-automation endpoints share corporate/CUI VLAN instead of isolated enclave")
        if not quarantine:
            score -= 15
            findings.append("Auto-quarantine disabled for unknown/unprofiled network fingerprints")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "zone_id": zid,
                "unmanaged_device_count": unmanaged,
                "rogue_nat_ap_detected": rogue,
                "iot_isolated_dedicated_vlan": isolated,
                "auto_quarantine_enabled": quarantine,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "CISA BOD 23-01 / NIST CM-8",
        "zones_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_shadow_iot_md(report: dict[str, Any]) -> str:
    lines = [
        "# Unmanaged Asset, Shadow IoT/OT & Rogue Gateway Discovery Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| Zone | Unmanaged | Rogue NAT/AP | IoT Isolated | Auto-Quarantine | Score | Status |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['zone_id']} | {r['unmanaged_device_count']} | {r['rogue_nat_ap_detected']} | "
            f"{r['iot_isolated_dedicated_vlan']} | {r['auto_quarantine_enabled']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/shadow-iot-unmanaged-asset/audit")
async def api_audit_shadow_iot(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_shadow_iot(body.get("zones")))


@router.post("/network/shadow-iot-unmanaged-asset/audit.md")
async def ui_audit_shadow_iot_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_shadow_iot_md(audit_shadow_iot(body.get("zones"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

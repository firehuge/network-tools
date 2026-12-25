"""Firewall Firmware EoL, CISA KEV CVE & HA Sync Lifecycle Auditor.

Audits firewall fleet lifecycle posture against CISA BOD 22-01 (KEV) and
NIST SI-2 / CM-3 for:
- Open CISA KEV exploited vulnerabilities on perimeter firewalls
- End-of-Life (EoL) or near-EoL (< 90d) firmware/hardware
- Out-of-sync Active/Standby HA configuration pairs
- Stale golden-config backups (> 7 days) or unverified firmware image signatures.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_FW_LIFECYCLE = [
    ("firewalls_evaluated", "Total firewalls audited for firmware/KEV/HA lifecycle", "int"),
    ("lifecycle_score", "Firewall lifecycle & KEV hygiene score (0-100)", "int"),
    ("kev_exposed_firewalls", "Firewalls with >= 1 open CISA KEV CVE", "int"),
    ("eol_or_near_eol", "Firewalls past EoL or within 90 days of EoL", "int"),
    ("ha_out_of_sync", "Firewalls with HA configuration out of sync", "int"),
    ("fleet_lifecycle_healthy", "True when score >= 85 and zero KEV/EoL criticals", "bool"),
]


def audit_fw_firmware_lifecycle(firewalls: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = list(firewalls or [])
    findings: list[dict[str, Any]] = []
    kev_cnt = 0
    eol_cnt = 0
    ha_oob = 0
    penalties = 0

    for fw in items:
        name = str(fw.get("name", "unnamed-fw"))
        vendor = str(fw.get("vendor", "unknown"))
        ver = str(fw.get("firmware_version", "unknown"))
        eol_days = int(fw.get("eol_days_remaining", 365))
        kevs = int(fw.get("open_kev_cves", 0))
        ha_sync = bool(fw.get("ha_config_in_sync", True))
        bkp_age = int(fw.get("backup_age_days", 1))
        signed = bool(fw.get("signed_image_verified", True))

        issues: list[str] = []
        sev = "low"

        if kevs > 0:
            kev_cnt += 1
            penalties += 40
            sev = "critical"
            issues.append(f"{kevs} open CISA KEV vulnerability(ies) require immediate patching")
        if eol_days <= 0:
            eol_cnt += 1
            penalties += 30
            sev = "critical"
            issues.append(f"Firmware/hardware '{ver}' is past End-of-Life ({eol_days}d)")
        elif eol_days <= 90:
            eol_cnt += 1
            penalties += 15
            if sev == "low":
                sev = "high"
            issues.append(f"Approaching End-of-Life in {eol_days} days")
        if not ha_sync:
            ha_oob += 1
            penalties += 20
            if sev != "critical":
                sev = "high"
            issues.append("HA Active/Standby configuration is out of sync")
        if bkp_age > 7 or not signed:
            penalties += 10
            if sev == "low":
                sev = "medium"
            issues.append(f"Config backup stale ({bkp_age}d) or firmware signature unverified")

        if issues:
            findings.append({"firewall": name, "vendor": vendor, "version": ver, "severity": sev, "issues": issues})

    score = max(0, 100 - min(100, penalties)) if items else 100
    return {
        "firewalls_evaluated": len(items),
        "lifecycle_score": score,
        "kev_exposed_firewalls": kev_cnt,
        "eol_or_near_eol": eol_cnt,
        "ha_out_of_sync": ha_oob,
        "fleet_lifecycle_healthy": score >= 85 and kev_cnt == 0 and eol_cnt == 0,
        "findings": findings,
    }


def render_fw_lifecycle_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Firewall Firmware EoL, CISA KEV & HA Sync Lifecycle Audit",
        f"- **Firewalls Audited:** `{res['firewalls_evaluated']}` | **Lifecycle Score:** `{res['lifecycle_score']}/100` (Healthy: `{res['fleet_lifecycle_healthy']}`)",
        f"- **CISA KEV Exposed:** `{res['kev_exposed_firewalls']}` | **EoL / <90d:** `{res['eol_or_near_eol']}` | **HA Out-of-Sync:** `{res['ha_out_of_sync']}`",
        "",
    ]
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] `{f['firewall']}`** (`{f['vendor']} {f['version']}`): {'; '.join(f['issues'])}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ha-firmware-cve-lifecycle/audit")
async def api_audit_fw_lifecycle(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_fw_firmware_lifecycle(body.get("firewalls"))
    return JSONResponse(res)


@router.post("/network/ha-firmware-cve-lifecycle/audit.md")
async def ui_audit_fw_lifecycle_md(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body = await request.json()
    res = audit_fw_firmware_lifecycle(body.get("firewalls"))
    return PlainTextResponse(render_fw_lifecycle_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

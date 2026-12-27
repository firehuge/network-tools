"""TrueNAS SCALE, OpenMediaVault and Unraid NAS iSCSI Firewall Auditor (FWV206D)."""
from __future__ import annotations

import sqlite3
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

TABLE = "fw_enterprise_truenas_openmediavault_unraid_nas_iscsi_fw_auditor"
CHECKS = [('iscsi_3260_chap_storage_vlan_only', 'Isolate iSCSI TCP 3260 on dedicated storage VLAN with mutual CHAP authentication', 25, 'critical'), ('smb3_encryption_nfsv4_kerberos_enforced', 'Disable SMBv1/v2 and enforce SMB3 encryption or NFSv4 Kerberos on file shares', 25, 'critical'), ('nas_webui_ssh_mgmt_subnet_only', 'Restrict TrueNAS/OMV/Unraid web UI and SSH to management subnet with 2FA', 20, 'high'), ('zfs_replication_ssh_egress_pinned', 'Allow-list ZFS send/receive replication traffic strictly to paired backup target IPs', 15, 'medium'), ('nas_zero_direct_internet_ingress', 'Confirm zero inbound WAN port-forwards or UPnP mappings reach NAS appliances', 15, 'medium')]

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("deployment_name", "Audited platform deployment name", "text"),
    ("passed_controls", "Number of passing firewall controls", "int"),
    ("total_controls", "Total evaluated firewall controls", "int"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("posture_grade", "Compliance posture verdict", "text"),
    ("findings_json", "JSON array of findings", "text"),
    ("created_at", "UTC timestamp of audit", "datetime"),
]


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {TABLE} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL DEFAULT 1,
            deployment_name TEXT NOT NULL DEFAULT '',
            passed_controls INTEGER NOT NULL DEFAULT 0,
            total_controls INTEGER NOT NULL DEFAULT 0,
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def evaluate_posture(controls: Dict[str, Any], deployment_name: str = "example-deployment") -> Dict[str, Any]:
    """Evaluate firewall segmentation and application security posture."""
    findings: List[Dict[str, str]] = []
    passed = 0
    risk = 0
    for key, desc, weight, severity in CHECKS:
        if bool(controls.get(key, False)):
            passed += 1
        else:
            risk += weight
            findings.append({"code": key, "severity": severity, "detail": desc})
    risk = min(100, risk)
    grade = "pass" if risk == 0 else ("warn" if risk < 40 else "fail")
    return {
        "schema": "mmit.fw.enterprise_nas_iscsi.v1",
        "deployment_name": deployment_name,
        "passed_controls": passed,
        "total_controls": len(CHECKS),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-truenas-openmediavault-unraid-nas-iscsi/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    orgs = apiq.allowed_orgs(tok)
    org_id = int(orgs[0]) if orgs else 1
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    controls = payload.get("controls") if isinstance(payload.get("controls"), dict) else payload
    name = str(payload.get("deployment_name") or "example-deployment")
    res = evaluate_posture(controls, deployment_name=name)
    res["org_id"] = org_id
    return JSONResponse(res)


@router.get("/network/fw-truenas-openmediavault-unraid-nas-iscsi/report.md")
async def md_report() -> PlainTextResponse:
    lines = ["# TrueNAS SCALE, OpenMediaVault and Unraid NAS iSCSI Firewall Auditor", ""]
    for key, desc, _w, sev in CHECKS:
        lines.append(f"- **{key}** ({sev}): {desc}")
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

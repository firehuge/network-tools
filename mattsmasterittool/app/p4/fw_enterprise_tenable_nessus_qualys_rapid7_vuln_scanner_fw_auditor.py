"""Tenable Nessus, Qualys, Rapid7 InsightVM and OpenVAS Vulnerability-Scanner Firewall Auditor (FWV212D)."""
from __future__ import annotations

import sqlite3
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

TABLE = "fw_enterprise_tenable_nessus_qualys_rapid7_vuln_scanner_fw_auditor"
CHECKS = [('nessus_8834_gvm_9392_secops_vlan_mfa_only', 'Restrict Nessus 8834, InsightVM 3780, and OpenVAS GVM 9392 strictly to SecOps VLAN', 25, 'critical'), ('scanner_credentialed_ssh_smb_egress_scoped', 'Scope scanner outbound SSH/WinRM/SMB credentialed-scan rules to approved scan windows', 25, 'critical'), ('scanner_appliance_inbound_from_targets_denied', 'Deny all new inbound sessions initiated from scanned target subnets back to scanners', 20, 'high'), ('qualys_tenable_cloud_feed_egress_fqdn_pinned', 'Pin scanner plugin-feed and cloud-console HTTPS egress strictly to vendor FQDNs', 15, 'medium'), ('ot_ics_subnets_excluded_from_active_portscan', 'Enforce firewall blocks preventing active aggressive scanners from probing OT/ICS PLCs', 15, 'medium')]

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
        "schema": "mmit.fw.vuln_scanner_zone.v1",
        "deployment_name": deployment_name,
        "passed_controls": passed,
        "total_controls": len(CHECKS),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-tenable-nessus-qualys-rapid7-vuln-scanner/audit")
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


@router.get("/network/fw-tenable-nessus-qualys-rapid7-vuln-scanner/report.md")
async def md_report() -> PlainTextResponse:
    lines = ["# Tenable Nessus, Qualys, Rapid7 InsightVM and OpenVAS Vulnerability-Scanner Firewall Auditor", ""]
    for key, desc, _w, sev in CHECKS:
        lines.append(f"- **{key}** ({sev}): {desc}")
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

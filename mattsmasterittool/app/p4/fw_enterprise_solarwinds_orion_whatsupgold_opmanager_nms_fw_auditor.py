"""SolarWinds Orion, WhatsUp Gold and OpManager Enterprise NMS Firewall Auditor (FWV212C)."""
from __future__ import annotations

import sqlite3
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

TABLE = "fw_enterprise_solarwinds_orion_whatsupgold_opmanager_nms_fw_auditor"
CHECKS = [('orion_17777_swis_and_webui_mgmt_vlan_only', 'Restrict Orion SWIS 17777/17778, WhatsUp Gold, and OpManager UI to management VLAN', 25, 'critical'), ('snmpv3_authpriv_161_v1v2c_blocked_at_fw', 'Block SNMPv1/v2c UDP 161 across zones and enforce SNMPv3 AuthPriv from poller IPs only', 25, 'critical'), ('nms_sql_1433_rabbitmq_5671_backend_isolated', 'Isolate NMS SQL Server 1433 and RabbitMQ 5671 TLS strictly between pollers and DB', 20, 'high'), ('nms_outbound_internet_egress_strictly_blocked', 'Block unsolicited outbound internet egress from NMS pollers (SUNBURST C2 containment)', 15, 'medium'), ('wmi_winrm_5986_ssh_polling_least_privilege', 'Allow WinRM HTTPS 5986 and SSH polling strictly from dedicated poller IPs to target zones', 15, 'medium')]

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
        "schema": "mmit.fw.enterprise_nms_poller.v1",
        "deployment_name": deployment_name,
        "passed_controls": passed,
        "total_controls": len(CHECKS),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-solarwinds-orion-whatsupgold-opmanager-nms/audit")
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


@router.get("/network/fw-solarwinds-orion-whatsupgold-opmanager-nms/report.md")
async def md_report() -> PlainTextResponse:
    lines = ["# SolarWinds Orion, WhatsUp Gold and OpManager Enterprise NMS Firewall Auditor", ""]
    for key, desc, _w, sev in CHECKS:
        lines.append(f"- **{key}** ({sev}): {desc}")
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

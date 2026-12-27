"""OpenMetadata, DataHub, Amundsen and Marquez Data-Catalog Firewall Auditor (FWV210C)."""
from __future__ import annotations

import sqlite3
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

TABLE = "fw_enterprise_openmetadata_datahub_amundsen_catalog_fw_auditor"
CHECKS = [('catalog_ui_8585_9002_sso_vpn_only', 'Restrict OpenMetadata 8585 and DataHub GMS 8080/9002 strictly to corporate SSO/VPN', 25, 'critical'), ('ingestion_runners_egress_to_warehouses_pinned', 'Allow-list metadata ingestion runners strictly to target Snowflake/BigQuery/DB endpoints', 25, 'critical'), ('kafka_opensearch_neo4j_backend_isolated', 'Isolate DataHub Kafka/OpenSearch and Amundsen Neo4j 7687 on internal data VLAN', 20, 'high'), ('openlineage_marquez_5000_api_token_mtls', 'Require API tokens and TLS on Marquez OpenLineage TCP 5000 lineage ingest endpoints', 15, 'medium'), ('pii_classification_exports_dlp_blocked_wan', 'Block unauthenticated bulk metadata/PII-tag export endpoints from external ingress', 15, 'medium')]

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
        "schema": "mmit.fw.data_catalog_lineage.v1",
        "deployment_name": deployment_name,
        "passed_controls": passed,
        "total_controls": len(CHECKS),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-openmetadata-datahub-amundsen-catalog/audit")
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


@router.get("/network/fw-openmetadata-datahub-amundsen-catalog/report.md")
async def md_report() -> PlainTextResponse:
    lines = ["# OpenMetadata, DataHub, Amundsen and Marquez Data-Catalog Firewall Auditor", ""]
    for key, desc, _w, sev in CHECKS:
        lines.append(f"- **{key}** ({sev}): {desc}")
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

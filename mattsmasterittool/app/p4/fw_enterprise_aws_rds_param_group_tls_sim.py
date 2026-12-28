"""AWS RDS DB Parameter Group Forced-TLS & Logging Auditor (sandbox Moto).

Audits RDS DB parameter groups via rds.describe_db_parameter_groups and
rds.describe_db_parameters for disabled TLS enforcement (rds.force_ssl=0 or
require_secure_transport=OFF) and disabled connection/disconnection audit logging.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("parameter_group_name", "RDS DB Parameter Group name", "text"),
    ("family", "RDS engine parameter group family", "text"),
    ("tls_enforced", "Whether rds.force_ssl=1 or require_secure_transport=ON is configured", "bool"),
    ("tls_param_value", "Observed TLS enforcement parameter value", "text"),
    ("audit_logging_enabled", "Whether connection/audit logging parameter is enabled", "bool"),
    ("risk_level", "Overall RDS parameter group security risk level", "enum"),
    ("findings", "List of RDS parameter group TLS and logging findings", "list"),
]


def evaluate_rds_param_groups(groups: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in groups:
        name = str(item.get("parameter_group_name") or "")
        family = str(item.get("family") or "")
        params = list(item.get("parameters") or [])
        pmap = {str(p.get("ParameterName") or "").lower(): str(p.get("ParameterValue") or "") for p in params if isinstance(p, dict)}

        tls_val = ""
        tls_enforced = False
        if "rds.force_ssl" in pmap:
            tls_val = pmap["rds.force_ssl"]
            tls_enforced = tls_val.strip().lower() in ("1", "true", "on")
        elif "require_secure_transport" in pmap:
            tls_val = pmap["require_secure_transport"]
            tls_enforced = tls_val.strip().lower() in ("1", "true", "on")

        audit_log = (
            pmap.get("log_connections", "").lower() in ("1", "true", "on")
            or pmap.get("general_log", "").lower() in ("1", "true", "on")
        )

        findings: list[str] = []
        if not tls_enforced:
            findings.append(f"RDS parameter group '{name}' does not enforce TLS (rds.force_ssl / require_secure_transport='{tls_val or 'unset'}')")
        if not audit_log:
            findings.append("Connection/audit logging parameter (log_connections/general_log) is not enabled")

        if not tls_enforced:
            risk = "high"
        elif not audit_log:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "parameter_group_name": name,
                "family": family,
                "tls_enforced": tls_enforced,
                "tls_param_value": tls_val or "unset",
                "audit_logging_enabled": audit_log,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_rds_param_group_tls_sim",
        "mode": "sandbox",
        "parameter_group_count": len(rows),
        "tls_disabled_count": sum(1 for r in rows if not r["tls_enforced"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_rds_param_groups(rds_client: Any, group_names: list[str] | None = None) -> dict[str, Any]:
    pgs = list(rds_client.describe_db_parameter_groups().get("DBParameterGroups") or [])
    records: list[dict[str, Any]] = []
    for pg in pgs:
        name = str(pg.get("DBParameterGroupName") or "")
        if group_names is not None and name not in group_names:
            continue
        params = list(rds_client.describe_db_parameters(DBParameterGroupName=name).get("Parameters") or [])
        records.append({"parameter_group_name": name, "family": str(pg.get("DBParameterGroupFamily") or ""), "parameters": params})
    return evaluate_rds_param_groups(records)


@router.post("/api/v1/network/aws-rds-param-group-tls/audit")
async def api_aws_rds_param_group_tls_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    groups = payload.get("parameter_groups")
    if isinstance(groups, list):
        return JSONResponse(evaluate_rds_param_groups(groups))
    return JSONResponse(evaluate_rds_param_groups([]))


@router.get("/network/aws-rds-param-group-tls/export.md")
async def ui_aws_rds_param_group_tls_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS RDS Parameter Group Forced-TLS Auditor (sandbox)\n\n"
        "Audits RDS DB parameter groups for forced TLS transport and connection audit logging.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

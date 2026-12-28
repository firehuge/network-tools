"""AWS Directory Service RADIUS MFA & SSO Posture Auditor (sandbox Moto).

Audits AWS Directory Service directories via ds.describe_directories for
missing RADIUS MFA integration (RadiusStatus) and disabled SSO posture.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("directory_name", "Directory Service FQDN name", "text"),
    ("radius_mfa_active", "Whether RADIUS MFA status is Completed", "bool"),
    ("sso_enabled", "Whether Directory Service SSO is enabled", "bool"),
    ("subnet_count", "Number of VPC subnets configured for directory HA", "int"),
    ("risk_level", "Overall Directory Service identity risk level", "enum"),
    ("findings", "List of Directory Service MFA and HA findings", "list"),
]


def evaluate_ds_directories(directories: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in directories:
        dname = str(item.get("Name") or item.get("directory_name") or "")
        rad_status = str(item.get("RadiusStatus") or "").strip().lower()
        mfa_ok = rad_status == "completed"
        sso = bool(item.get("SsoEnabled", False))
        vpc_cfg = item.get("VpcSettings") if isinstance(item.get("VpcSettings"), dict) else {}
        subnets = vpc_cfg.get("SubnetIds") if isinstance(vpc_cfg.get("SubnetIds"), list) else []

        findings: list[str] = []
        if not mfa_ok:
            findings.append(f"Directory '{dname}' does not have active RADIUS MFA (RadiusStatus={item.get('RadiusStatus') or 'None'})")
        if len(subnets) < 2:
            findings.append(f"Directory '{dname}' spans fewer than 2 VPC subnets ({len(subnets)} found)")

        if not mfa_ok:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "directory_name": dname,
            "radius_mfa_active": mfa_ok,
            "sso_enabled": sso,
            "subnet_count": len(subnets),
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_ds_mfa_sso_sim",
        "mode": "sandbox",
        "directory_count": len(rows),
        "missing_mfa_count": sum(1 for r in rows if not r["radius_mfa_active"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_ds_directories(ds_client: Any) -> dict[str, Any]:
    dirs = ds_client.describe_directories().get("DirectoryDescriptions", [])
    return evaluate_ds_directories(dirs)


@router.post("/api/v1/network/aws-ds-mfa-sso/audit")
async def api_aws_ds_mfa_sso_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    dirs = payload.get("directories") if isinstance(payload, dict) and isinstance(payload.get("directories"), list) else []
    return JSONResponse(evaluate_ds_directories(dirs))


@router.get("/network/aws-ds-mfa-sso/report.md")
async def ui_aws_ds_mfa_sso_markdown() -> PlainTextResponse:
    sample = evaluate_ds_directories([
        {"Name": "corp.example.org", "RadiusStatus": "Completed", "SsoEnabled": True, "VpcSettings": {"SubnetIds": ["subnet-1", "subnet-2"]}}
    ])
    lines = ["# AWS Directory Service MFA & SSO Audit (sandbox)", "", "| Directory | RADIUS MFA | SSO | Subnets | Risk |", "| --- | --- | --- | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['directory_name']} | {r['radius_mfa_active']} | {r['sso_enabled']} | {r['subnet_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

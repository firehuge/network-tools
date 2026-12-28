"""AWS Lake Formation Default Permission & Admin Auditor (sandbox Moto).

Audits Lake Formation data lake settings via lakeformation.get_data_lake_settings
for default database/table permissions granted to IAM_ALLOWED_PRINCIPALS (which
bypass Lake Formation governance) and for missing data lake administrators.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("setting", "Lake Formation data lake settings scope", "text"),
    ("iam_allowed_defaults", "Whether default create permissions grant IAM_ALLOWED_PRINCIPALS", "bool"),
    ("admin_count", "Number of configured data lake administrators", "int"),
    ("external_filtering", "Whether external data filtering is allowed", "bool"),
    ("risk_level", "Overall Lake Formation governance risk level", "enum"),
    ("findings", "List of Lake Formation governance findings", "list"),
]


def _grants_iam_allowed(perms: Any) -> bool:
    if not isinstance(perms, list):
        return False
    for p in perms:
        if not isinstance(p, dict):
            continue
        principal = p.get("Principal") if isinstance(p.get("Principal"), dict) else {}
        if str(principal.get("DataLakePrincipalIdentifier") or "") == "IAM_ALLOWED_PRINCIPALS":
            return True
    return False


def evaluate_lakeformation_settings(settings: dict[str, Any]) -> dict[str, Any]:
    st = settings if isinstance(settings, dict) else {}
    if isinstance(st.get("DataLakeSettings"), dict):
        st = st["DataLakeSettings"]
    iam_allowed = _grants_iam_allowed(st.get("CreateDatabaseDefaultPermissions")) or _grants_iam_allowed(st.get("CreateTableDefaultPermissions"))
    admins = st.get("DataLakeAdmins") if isinstance(st.get("DataLakeAdmins"), list) else []
    external = bool(st.get("AllowExternalDataFiltering", False))

    findings: list[str] = []
    if iam_allowed:
        findings.append("Default database/table permissions grant IAM_ALLOWED_PRINCIPALS, bypassing Lake Formation governance")
    if not admins:
        findings.append("No Lake Formation data lake administrators are configured")
    if external:
        findings.append("External data filtering is allowed for third-party query engines")

    if iam_allowed:
        risk = "high"
    elif findings:
        risk = "medium"
    else:
        risk = "pass"

    row = {
        "setting": "data-lake-settings",
        "iam_allowed_defaults": iam_allowed,
        "admin_count": len(admins),
        "external_filtering": external,
        "risk_level": risk,
        "findings": findings,
    }
    return {
        "auditor": "fw_enterprise_aws_lakeformation_defaults_sim",
        "mode": "sandbox",
        "setting_count": 1,
        "iam_allowed_count": 1 if iam_allowed else 0,
        "high_risk_count": 1 if risk == "high" else 0,
        "results": [row],
    }


def audit_aws_lakeformation_settings(lakeformation_client: Any) -> dict[str, Any]:
    settings = lakeformation_client.get_data_lake_settings().get("DataLakeSettings", {})
    return evaluate_lakeformation_settings(settings)


@router.post("/api/v1/network/aws-lakeformation-defaults/audit")
async def api_aws_lakeformation_defaults_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    settings = payload.get("settings") if isinstance(payload, dict) and isinstance(payload.get("settings"), dict) else {}
    return JSONResponse(evaluate_lakeformation_settings(settings))


@router.get("/network/aws-lakeformation-defaults/report.md")
async def ui_aws_lakeformation_defaults_markdown() -> PlainTextResponse:
    sample = evaluate_lakeformation_settings({
        "DataLakeAdmins": [{"DataLakePrincipalIdentifier": "arn:aws:iam::123456789012:role/lake-admin"}],
        "CreateDatabaseDefaultPermissions": [],
        "CreateTableDefaultPermissions": [],
    })
    lines = ["# AWS Lake Formation Defaults Audit (sandbox)", "", "| Scope | IAM Allowed Defaults | Admins | Risk |", "| --- | --- | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['setting']} | {r['iam_allowed_defaults']} | {r['admin_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

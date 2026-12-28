"""AWS QuickSight Public Sharing & Termination Protection Auditor (sandbox Moto).

Audits Amazon QuickSight account settings via quicksight.describe_account_settings
for public dashboard sharing being enabled and account termination protection
being disabled.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("account_name", "QuickSight account name", "text"),
    ("public_sharing_enabled", "Whether public dashboard sharing is enabled", "bool"),
    ("termination_protection_enabled", "Whether account termination protection is enabled", "bool"),
    ("risk_level", "Overall QuickSight account settings risk level", "enum"),
    ("findings", "List of QuickSight account settings findings", "list"),
]


def evaluate_quicksight_settings(settings: dict[str, Any]) -> dict[str, Any]:
    st = settings if isinstance(settings, dict) else {}
    if isinstance(st.get("AccountSettings"), dict):
        st = st["AccountSettings"]
    name = str(st.get("AccountName") or "")
    public = bool(st.get("PublicSharingEnabled", False))
    term = bool(st.get("TerminationProtectionEnabled", False))

    findings: list[str] = []
    if public:
        findings.append("QuickSight public dashboard sharing is enabled")
    if not term:
        findings.append("QuickSight account termination protection is disabled")

    if public:
        risk = "high"
    elif findings:
        risk = "medium"
    else:
        risk = "pass"

    row = {
        "account_name": name,
        "public_sharing_enabled": public,
        "termination_protection_enabled": term,
        "risk_level": risk,
        "findings": findings,
    }
    return {
        "auditor": "fw_enterprise_aws_quicksight_sharing_sim",
        "mode": "sandbox",
        "account_count": 1,
        "public_sharing_count": 1 if public else 0,
        "high_risk_count": 1 if risk == "high" else 0,
        "results": [row],
    }


def audit_aws_quicksight_settings(quicksight_client: Any, account_id: str) -> dict[str, Any]:
    settings = quicksight_client.describe_account_settings(AwsAccountId=account_id).get("AccountSettings", {})
    return evaluate_quicksight_settings(settings)


@router.post("/api/v1/network/aws-quicksight-sharing/audit")
async def api_aws_quicksight_sharing_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    settings = payload.get("settings") if isinstance(payload, dict) and isinstance(payload.get("settings"), dict) else {}
    return JSONResponse(evaluate_quicksight_settings(settings))


@router.get("/network/aws-quicksight-sharing/report.md")
async def ui_aws_quicksight_sharing_markdown() -> PlainTextResponse:
    sample = evaluate_quicksight_settings({"AccountName": "analytics", "PublicSharingEnabled": False, "TerminationProtectionEnabled": True})
    lines = ["# AWS QuickSight Sharing Audit (sandbox)", "", "| Account | Public Sharing | Termination Protection | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['account_name']} | {r['public_sharing_enabled']} | {r['termination_protection_enabled']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

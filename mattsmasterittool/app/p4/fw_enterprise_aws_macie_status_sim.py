"""AWS Macie Session Status Auditor (sandbox Moto).

Audits Amazon Macie via macie2.get_macie_session for accounts where Macie is
not enabled or is paused, leaving S3 sensitive-data discovery inactive.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("scope", "Macie account session scope", "text"),
    ("macie_status", "Macie session status (ENABLED, PAUSED or DISABLED)", "enum"),
    ("finding_frequency", "Macie finding publishing frequency", "text"),
    ("macie_enabled", "Whether Macie is enabled for the account", "bool"),
    ("risk_level", "Overall Macie enablement risk level", "enum"),
    ("findings", "List of Macie enablement findings", "list"),
]


def evaluate_macie_session(session: dict[str, Any]) -> dict[str, Any]:
    sess = session if isinstance(session, dict) else {}
    status = str(sess.get("status") or sess.get("macie_status") or "DISABLED").upper()
    freq = str(sess.get("findingPublishingFrequency") or "")
    enabled = status == "ENABLED"

    findings: list[str] = []
    if status == "DISABLED":
        findings.append("Amazon Macie is not enabled for this account")
    elif not enabled:
        findings.append(f"Amazon Macie session status is {status}, not ENABLED")

    if enabled:
        risk = "pass"
    elif status == "PAUSED":
        risk = "medium"
    else:
        risk = "high"

    row = {
        "scope": "macie-session",
        "macie_status": status,
        "finding_frequency": freq,
        "macie_enabled": enabled,
        "risk_level": risk,
        "findings": findings,
    }
    return {
        "auditor": "fw_enterprise_aws_macie_status_sim",
        "mode": "sandbox",
        "scope_count": 1,
        "macie_disabled_count": 0 if enabled else 1,
        "high_risk_count": 1 if risk == "high" else 0,
        "results": [row],
    }


def audit_aws_macie_session(macie_client: Any) -> dict[str, Any]:
    try:
        session = macie_client.get_macie_session()
    except Exception:
        session = {"status": "DISABLED"}
    return evaluate_macie_session(session)


@router.post("/api/v1/network/aws-macie-status/audit")
async def api_aws_macie_status_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    session = payload.get("session") if isinstance(payload, dict) and isinstance(payload.get("session"), dict) else {}
    return JSONResponse(evaluate_macie_session(session))


@router.get("/network/aws-macie-status/report.md")
async def ui_aws_macie_status_markdown() -> PlainTextResponse:
    sample = evaluate_macie_session({"status": "ENABLED", "findingPublishingFrequency": "FIFTEEN_MINUTES"})
    lines = ["# AWS Macie Session Status Audit (sandbox)", "", "| Scope | Status | Enabled | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['scope']} | {r['macie_status']} | {r['macie_enabled']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

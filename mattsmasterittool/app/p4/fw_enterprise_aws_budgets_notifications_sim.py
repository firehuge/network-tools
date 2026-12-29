"""AWS Budgets Notification Auditor (sandbox Moto).

Audits AWS Budgets via budgets.describe_budgets and
budgets.describe_notifications_for_budget for budgets that have no alert
notifications configured.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("budget_name", "AWS Budgets budget name", "text"),
    ("budget_type", "Budget type (COST, USAGE, etc.)", "text"),
    ("notification_count", "Number of alert notifications configured", "int"),
    ("notifications_configured", "Whether at least one alert notification exists", "bool"),
    ("risk_level", "Overall budget alerting risk level", "enum"),
    ("findings", "List of budget notification findings", "list"),
]


def evaluate_budgets(budgets: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in budgets:
        if not isinstance(item, dict):
            continue
        name = str(item.get("BudgetName") or item.get("budget_name") or "")
        btype = str(item.get("BudgetType") or "")
        notifs = item.get("Notifications") if isinstance(item.get("Notifications"), list) else []
        count = len(notifs)

        findings: list[str] = []
        if count == 0:
            findings.append(f"Budget '{name}' has no alert notifications configured")

        rows.append({
            "budget_name": name,
            "budget_type": btype,
            "notification_count": count,
            "notifications_configured": count > 0,
            "risk_level": "pass" if count > 0 else "medium",
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_budgets_notifications_sim",
        "mode": "sandbox",
        "budget_count": len(rows),
        "no_notification_count": sum(1 for r in rows if not r["notifications_configured"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_budgets(budgets_client: Any, account_id: str) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    token: str | None = None
    while True:
        kwargs: dict[str, Any] = {"AccountId": account_id}
        if token:
            kwargs["NextToken"] = token
        page = budgets_client.describe_budgets(**kwargs)
        for b in page.get("Budgets", []):
            name = b.get("BudgetName")
            notifs: list[dict[str, Any]] = []
            if name:
                try:
                    notifs = budgets_client.describe_notifications_for_budget(AccountId=account_id, BudgetName=name).get("Notifications", [])
                except Exception:
                    notifs = []
            detailed.append({**b, "Notifications": notifs})
        token = page.get("NextToken")
        if not token:
            break
    return evaluate_budgets(detailed)


@router.post("/api/v1/network/aws-budgets-notifications/audit")
async def api_aws_budgets_notifications_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    budgets = payload.get("budgets") if isinstance(payload, dict) and isinstance(payload.get("budgets"), list) else []
    return JSONResponse(evaluate_budgets(budgets))


@router.get("/network/aws-budgets-notifications/report.md")
async def ui_aws_budgets_notifications_markdown() -> PlainTextResponse:
    sample = evaluate_budgets([{"BudgetName": "monthly", "BudgetType": "COST", "Notifications": [{"NotificationType": "ACTUAL"}]}])
    lines = ["# AWS Budgets Notification Audit (sandbox)", "", "| Budget | Type | Notifications | Risk |", "| --- | --- | ---: | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['budget_name']} | {r['budget_type']} | {r['notification_count']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

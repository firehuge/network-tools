"""AWS SNS Subscription Cleartext HTTP & Exposure Auditor (sandbox Moto).

Audits SNS subscriptions via sns.list_subscriptions for cleartext http:// webhook
endpoints (NIST SC-8), unconfirmed/pending subscriptions, and unencrypted email delivery.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("subscription_arn", "SNS Subscription ARN or status", "text"),
    ("topic_arn", "SNS Topic ARN", "text"),
    ("protocol", "Delivery protocol (https, http, sqs, lambda, email)", "text"),
    ("endpoint", "Target delivery endpoint", "text"),
    ("is_cleartext_http", "Whether subscription delivers over cleartext HTTP", "bool"),
    ("pending_confirmation", "Whether subscription is unconfirmed", "bool"),
    ("risk_level", "Overall SNS subscription risk level", "enum"),
    ("findings", "List of SNS subscription transport security findings", "list"),
]


def evaluate_sns_subscriptions(subscriptions: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for sub in subscriptions:
        sub_arn = str(sub.get("SubscriptionArn") or "")
        topic_arn = str(sub.get("TopicArn") or "")
        proto = str(sub.get("Protocol") or "").strip().lower()
        endpoint = str(sub.get("Endpoint") or "").strip()
        findings: list[str] = []

        is_http = proto == "http" or endpoint.lower().startswith("http://")
        pending = sub_arn.lower() == "pendingconfirmation"

        if is_http:
            findings.append("SNS subscription uses cleartext HTTP delivery instead of HTTPS (NIST SC-8)")
        if proto in ("email", "email-json"):
            findings.append("SNS email subscription sends alert payloads over unencrypted SMTP transport")
        if pending:
            findings.append("SNS subscription is stuck in PendingConfirmation state")

        if is_http:
            risk = "high"
        elif pending or proto in ("email", "email-json"):
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "subscription_arn": sub_arn,
                "topic_arn": topic_arn,
                "protocol": proto,
                "endpoint": endpoint,
                "is_cleartext_http": is_http,
                "pending_confirmation": pending,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_sns_subscription_sim",
        "mode": "sandbox",
        "subscription_count": len(rows),
        "cleartext_http_count": sum(1 for r in rows if r["is_cleartext_http"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_sns_subscriptions(sns_client: Any) -> dict[str, Any]:
    subs = list(sns_client.list_subscriptions().get("Subscriptions") or [])
    return evaluate_sns_subscriptions(subs)


@router.post("/api/v1/network/aws-sns-subscription/audit")
async def api_aws_sns_subscription_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    subs = payload.get("subscriptions")
    if isinstance(subs, list):
        return JSONResponse(evaluate_sns_subscriptions(subs))
    return JSONResponse(evaluate_sns_subscriptions([]))


@router.get("/network/aws-sns-subscription/export.md")
async def ui_aws_sns_subscription_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS SNS Subscription Transport & Exposure Auditor (sandbox)\n\n"
        "Audits SNS subscriptions for cleartext HTTP webhooks and unconfirmed/unencrypted endpoints.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

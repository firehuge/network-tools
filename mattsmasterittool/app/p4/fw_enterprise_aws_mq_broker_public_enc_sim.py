"""AWS Amazon MQ Broker Public Access, Auto-Upgrade & Audit Logging Auditor (sandbox Moto).

Audits Amazon MQ brokers via mq.list_brokers and mq.describe_broker for
PubliclyAccessible exposure, disabled AutoMinorVersionUpgrade, and missing audit logs.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("broker_name", "Amazon MQ broker name", "text"),
    ("engine_type", "MQ broker engine type (ACTIVEMQ or RABBITMQ)", "text"),
    ("publicly_accessible", "Whether the MQ broker is publicly accessible", "bool"),
    ("auto_minor_upgrade", "Whether AutoMinorVersionUpgrade is enabled", "bool"),
    ("audit_logging", "Whether MQ audit logging is enabled", "bool"),
    ("risk_level", "Overall Amazon MQ broker security risk level", "enum"),
    ("findings", "List of Amazon MQ broker posture findings", "list"),
]


def evaluate_mq_brokers(brokers: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in brokers:
        bname = str(item.get("BrokerName") or item.get("broker_name") or "")
        eng = str(item.get("EngineType") or item.get("engine_type") or "UNKNOWN")
        pub = bool(item.get("PubliclyAccessible", False))
        auto_up = bool(item.get("AutoMinorVersionUpgrade", False))
        logs = item.get("Logs") if isinstance(item.get("Logs"), dict) else {}
        audit_log = bool(logs.get("Audit", False))

        findings: list[str] = []
        if pub:
            findings.append(f"Amazon MQ broker '{bname}' ({eng}) is PubliclyAccessible")
        if not auto_up:
            findings.append(f"Amazon MQ broker '{bname}' has AutoMinorVersionUpgrade disabled")
        if not audit_log:
            findings.append(f"Amazon MQ broker '{bname}' has Audit logging disabled")

        if pub:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "broker_name": bname,
            "engine_type": eng,
            "publicly_accessible": pub,
            "auto_minor_upgrade": auto_up,
            "audit_logging": audit_log,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_mq_broker_public_enc_sim",
        "mode": "sandbox",
        "broker_count": len(rows),
        "public_broker_count": sum(1 for r in rows if r["publicly_accessible"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_mq_brokers(mq_client: Any) -> dict[str, Any]:
    summaries = mq_client.list_brokers().get("BrokerSummaries", [])
    detailed = [mq_client.describe_broker(BrokerId=b["BrokerId"]) for b in summaries if b.get("BrokerId")]
    return evaluate_mq_brokers(detailed)


@router.post("/api/v1/network/aws-mq-broker-public-enc/audit")
async def api_aws_mq_broker_public_enc_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    brokers = payload.get("brokers") if isinstance(payload, dict) and isinstance(payload.get("brokers"), list) else []
    return JSONResponse(evaluate_mq_brokers(brokers))


@router.get("/network/aws-mq-broker-public-enc/report.md")
async def ui_aws_mq_broker_public_enc_markdown() -> PlainTextResponse:
    sample = evaluate_mq_brokers([
        {"BrokerName": "mq-prod", "EngineType": "ACTIVEMQ", "PubliclyAccessible": False, "AutoMinorVersionUpgrade": True, "Logs": {"Audit": True}}
    ])
    lines = ["# AWS Amazon MQ Broker Audit (sandbox)", "", "| Broker | Engine | Public | Auto-Upgrade | Audit Log | Risk |", "| --- | --- | --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['broker_name']} | {r['engine_type']} | {r['publicly_accessible']} | {r['auto_minor_upgrade']} | {r['audit_logging']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

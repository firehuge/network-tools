"""AWS IoT Core Policy Wildcard Over-Privilege Auditor (sandbox Moto).

Audits AWS IoT Core policies via iot.list_policies and iot.get_policy for
wildcard Action (iot:* or *) and wildcard Resource (*) allow statements.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("policy_name", "AWS IoT Core policy name", "text"),
    ("wildcard_action", "Whether any Allow statement grants iot:* or *", "bool"),
    ("wildcard_resource", "Whether any Allow statement targets Resource *", "bool"),
    ("risk_level", "Overall IoT Core policy security risk level", "enum"),
    ("findings", "List of IoT Core policy least-privilege findings", "list"),
]


def _as_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(v) for v in val]
    if val is None:
        return []
    return [str(val)]


def evaluate_iot_policies(policies: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in policies:
        pname = str(item.get("policyName") or item.get("policy_name") or "")
        raw_doc = item.get("policyDocument") or item.get("document") or {}
        if isinstance(raw_doc, str):
            try:
                doc = json.loads(raw_doc)
            except Exception:
                doc = {}
        elif isinstance(raw_doc, dict):
            doc = raw_doc
        else:
            doc = {}
        stmts = doc.get("Statement") if isinstance(doc.get("Statement"), list) else ([doc["Statement"]] if isinstance(doc.get("Statement"), dict) else [])
        wc_action = False
        wc_resource = False
        for st in stmts:
            if not isinstance(st, dict) or str(st.get("Effect") or "").lower() != "allow":
                continue
            actions = [a.lower() for a in _as_list(st.get("Action"))]
            resources = _as_list(st.get("Resource"))
            if any(a in ("*", "iot:*") for a in actions):
                wc_action = True
            if any(r == "*" for r in resources):
                wc_resource = True

        findings: list[str] = []
        if wc_action:
            findings.append(f"IoT policy '{pname}' grants wildcard Action (iot:* or *)")
        if wc_resource:
            findings.append(f"IoT policy '{pname}' allows unrestricted Resource '*'")

        if wc_action and wc_resource:
            risk = "high"
        elif findings:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "policy_name": pname,
            "wildcard_action": wc_action,
            "wildcard_resource": wc_resource,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_iot_policy_wildcard_sim",
        "mode": "sandbox",
        "policy_count": len(rows),
        "wildcard_policy_count": sum(1 for r in rows if r["wildcard_action"] or r["wildcard_resource"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_iot_policies(iot_client: Any) -> dict[str, Any]:
    summaries = iot_client.list_policies().get("policies", [])
    detailed = [
        iot_client.get_policy(policyName=p["policyName"])
        for p in summaries
        if p.get("policyName")
    ]
    return evaluate_iot_policies(detailed)


@router.post("/api/v1/network/aws-iot-policy-wildcard/audit")
async def api_aws_iot_policy_wildcard_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    policies = payload.get("policies") if isinstance(payload, dict) and isinstance(payload.get("policies"), list) else []
    return JSONResponse(evaluate_iot_policies(policies))


@router.get("/network/aws-iot-policy-wildcard/report.md")
async def ui_aws_iot_policy_wildcard_markdown() -> PlainTextResponse:
    sample = evaluate_iot_policies([
        {"policyName": "sensor-publish", "policyDocument": {"Statement": [{"Effect": "Allow", "Action": "iot:Publish", "Resource": "arn:aws:iot:us-east-1:123456789012:topic/sensors/*"}]}}
    ])
    lines = ["# AWS IoT Core Policy Wildcard Audit (sandbox)", "", "| Policy | Wildcard Action | Wildcard Resource | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['policy_name']} | {r['wildcard_action']} | {r['wildcard_resource']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

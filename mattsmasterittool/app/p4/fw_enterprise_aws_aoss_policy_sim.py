"""AWS OpenSearch Serverless Network & Encryption Policy Auditor (sandbox Moto).

Audits OpenSearch Serverless security policies via
opensearchserverless.list_security_policies and get_security_policy for network
policies that allow public access and encryption policies that use an AWS owned
key instead of a customer managed KMS key.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("policy_name", "OpenSearch Serverless security policy name", "text"),
    ("policy_type", "Security policy type (network or encryption)", "enum"),
    ("public_access", "Whether a network policy allows public access", "bool"),
    ("customer_managed_kms", "Whether an encryption policy uses a customer managed KMS key", "bool"),
    ("risk_level", "Overall OpenSearch Serverless policy risk level", "enum"),
    ("findings", "List of OpenSearch Serverless policy findings", "list"),
]


def _policy_doc(raw: Any) -> Any:
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except Exception:
            return None
    return raw


def evaluate_aoss_policies(policies: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in policies:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("policy_name") or "")
        ptype = str(item.get("type") or item.get("policy_type") or "").lower()
        doc = _policy_doc(item.get("policy"))

        public = False
        cmk = False
        findings: list[str] = []
        if ptype == "network":
            entries = doc if isinstance(doc, list) else ([doc] if isinstance(doc, dict) else [])
            public = any(isinstance(e, dict) and bool(e.get("AllowFromPublic", False)) for e in entries)
            if public:
                findings.append(f"Network policy '{name}' allows public access (AllowFromPublic=true)")
            risk = "high" if public else "pass"
        elif ptype == "encryption":
            enc = doc if isinstance(doc, dict) else {}
            aws_owned = bool(enc.get("AWSOwnedKey", False))
            kms = str(enc.get("KmsARN") or "")
            cmk = bool(kms) and not aws_owned
            if not cmk:
                findings.append(f"Encryption policy '{name}' uses an AWS owned key instead of a customer managed KMS key")
            risk = "pass" if cmk else "medium"
        else:
            risk = "pass"

        rows.append({
            "policy_name": name,
            "policy_type": ptype,
            "public_access": public,
            "customer_managed_kms": cmk,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_aoss_policy_sim",
        "mode": "sandbox",
        "policy_count": len(rows),
        "public_policy_count": sum(1 for r in rows if r["public_access"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_aoss_policies(aoss_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for ptype in ("network", "encryption"):
        for summary in aoss_client.list_security_policies(type=ptype).get("securityPolicySummaries", []):
            name = summary.get("name")
            if not name:
                continue
            detail = aoss_client.get_security_policy(name=name, type=ptype).get("securityPolicyDetail", {})
            detailed.append(detail or {**summary, "type": ptype})
    return evaluate_aoss_policies(detailed)


@router.post("/api/v1/network/aws-aoss-policy/audit")
async def api_aws_aoss_policy_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    policies = payload.get("policies") if isinstance(payload, dict) and isinstance(payload.get("policies"), list) else []
    return JSONResponse(evaluate_aoss_policies(policies))


@router.get("/network/aws-aoss-policy/report.md")
async def ui_aws_aoss_policy_markdown() -> PlainTextResponse:
    sample = evaluate_aoss_policies([
        {"name": "netpriv", "type": "network", "policy": [{"Rules": [{"ResourceType": "collection", "Resource": ["collection/priv"]}], "AllowFromPublic": False}]},
        {"name": "enccmk", "type": "encryption", "policy": {"Rules": [{"ResourceType": "collection", "Resource": ["collection/priv"]}], "AWSOwnedKey": False, "KmsARN": "arn:aws:kms:us-east-1:123456789012:key/cmk-aoss"}},
    ])
    lines = ["# AWS OpenSearch Serverless Policy Audit (sandbox)", "", "| Policy | Type | Public | Customer KMS | Risk |", "| --- | --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['policy_name']} | {r['policy_type']} | {r['public_access']} | {r['customer_managed_kms']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

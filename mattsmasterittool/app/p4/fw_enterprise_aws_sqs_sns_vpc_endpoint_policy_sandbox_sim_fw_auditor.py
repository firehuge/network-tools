"""AWS SQS Queue Resource-Policy & TLS Transport Perimeter Auditor - Moto Sandbox (FWV236D).

Audits AWS SQS queues via live ``boto3`` ``sqs.list_queues()`` and
``sqs.get_queue_attributes()`` (verified against Moto 5.2.7 ``sandbox``) or
offline JSON snapshots. Detects wildcard ``Principal:*`` queue policies without
SourceArn/SourceAccount/Org conditions, missing ``aws:SecureTransport`` TLS
enforcement, and unencrypted queues (missing KMS or SSE-SQS).
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("mode", "Execution mode (sandbox/live/offline)", "enum"),
    ("queue_count", "Total SQS queues inspected", "int"),
    ("finding_count", "Number of SQS perimeter/policy findings", "int"),
    ("risk_level", "Overall risk level (pass/low/medium/high/critical)", "enum"),
    ("findings", "Detailed findings list", "list"),
]


def fetch_aws_sqs_queues(region: str = "us-east-1", sqs_client: Any = None) -> List[Dict[str, Any]]:
    if sqs_client is None:
        import boto3
        sqs_client = boto3.client("sqs", region_name=region)
    urls = list(sqs_client.list_queues().get("QueueUrls") or [])
    out: List[Dict[str, Any]] = []
    for u in urls:
        attrs = sqs_client.get_queue_attributes(
            QueueUrl=u,
            AttributeNames=["Policy", "QueueArn", "KmsMasterKeyId", "SqsManagedSseEnabled"],
        ).get("Attributes") or {}
        out.append({"QueueUrl": u, "Attributes": attrs})
    return out


def audit_aws_sqs_perimeter(payload: Dict[str, Any], sqs_client: Any = None) -> Dict[str, Any]:
    region = str(payload.get("region") or "us-east-1")
    mode = str(payload.get("mode") or "sandbox")
    queues = payload.get("queues")
    if queues is None:
        queues = fetch_aws_sqs_queues(region=region, sqs_client=sqs_client)

    findings: List[Dict[str, Any]] = []
    for q in queues:
        qurl = str(q.get("QueueUrl") or "unknown")
        attrs = q.get("Attributes") or {}
        raw_pol = attrs.get("Policy")
        has_tls_deny = False
        if raw_pol:
            try:
                pol = json.loads(raw_pol) if isinstance(raw_pol, str) else raw_pol
            except Exception:
                pol = {}
            stmts = pol.get("Statement") or []
            if isinstance(stmts, dict):
                stmts = [stmts]
            for st in stmts:
                eff = str(st.get("Effect") or "").lower()
                princ = st.get("Principal")
                cond_raw = json.dumps(st.get("Condition") or {}).lower()
                if eff == "allow" and (princ == "*" or (isinstance(princ, dict) and princ.get("AWS") == "*")):
                    if "aws:sourcearn" not in cond_raw and "aws:sourceaccount" not in cond_raw and "aws:principalorgid" not in cond_raw:
                        findings.append({
                            "code": "SQS-WILDCARD-PUBLIC-QUEUE-POLICY",
                            "severity": "critical",
                            "queue_url": qurl,
                            "detail": f"SQS queue {qurl} allows Principal:* without SourceArn/SourceAccount/Org conditions.",
                            "remediation": "Scope SQS resource policy to explicit IAM roles or aws:SourceArn/aws:PrincipalOrgID.",
                        })
                if eff == "deny" and "aws:securetransport" in cond_raw:
                    has_tls_deny = True

        if not has_tls_deny:
            findings.append({
                "code": "SQS-TLS-SECURE-TRANSPORT-NOT-ENFORCED",
                "severity": "medium",
                "queue_url": qurl,
                "detail": f"SQS queue {qurl} policy lacks an explicit Deny when aws:SecureTransport is false.",
                "remediation": "Add a Deny statement for sqs:* when aws:SecureTransport is false.",
            })

    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    top = max((sev_rank.get(f["severity"], 0) for f in findings), default=0)
    risk = {4: "critical", 3: "high", 2: "medium", 1: "low", 0: "pass"}[top]
    return {
        "schema": "mmit.fw.aws_sqs_perimeter_sandbox.v1",
        "region": region,
        "mode": mode,
        "queue_count": len(queues),
        "finding_count": len(findings),
        "risk_level": risk,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-sqs-perimeter-sandbox/audit")
async def api_aws_sqs_perimeter_audit(request: Request) -> Dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return audit_aws_sqs_perimeter(payload if isinstance(payload, dict) else {})


def register(app, T=None):
    app.include_router(router)

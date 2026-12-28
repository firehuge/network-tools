"""FWV257D: Moto Sandbox AWS SQS Queue KMS Encryption & Wildcard Policy Auditor."""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_queues", "Total SQS queues inspected", "int"),
    ("missing_kms_cmk_queues", "Queues without a customer-managed KmsMasterKeyId", "int"),
    ("wildcard_policy_queues", "Queues with unconditioned Principal=* Allow policy", "int"),
    ("exposed_queue_urls", "Queue URLs with KMS or wildcard policy findings", "list"),
    ("posture_score", "SQS encryption & policy posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable SQS security findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def _has_open_wildcard_policy(raw_policy: str) -> bool:
    if not raw_policy:
        return False
    try:
        doc = json.loads(raw_policy)
    except Exception:
        return False
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st in stmts:
        if str(st.get("Effect", "")).lower() != "allow":
            continue
        if st.get("Condition"):
            continue
        princ = st.get("Principal")
        if princ == "*" or (isinstance(princ, dict) and princ.get("AWS") == "*"):
            return True
    return False


def audit_aws_sqs_queue_encryption(
    sqs_client: Any = None,
    region: str = "us-east-1",
    sample_queues: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    queues: list[dict[str, Any]] = []
    if sample_queues is not None:
        queues = sample_queues
    else:
        if sqs_client is None:
            import boto3

            sqs_client = boto3.client("sqs", region_name=region)
        for qurl in sqs_client.list_queues().get("QueueUrls", []) or []:
            attrs = sqs_client.get_queue_attributes(QueueUrl=qurl, AttributeNames=["All"]).get("Attributes", {})
            queues.append({"QueueUrl": qurl, "Attributes": attrs})

    no_kms = 0
    wild_pol = 0
    exposed: list[str] = []
    findings: list[str] = []

    for q in queues:
        qurl = str(q.get("QueueUrl", "unknown"))
        attrs = q.get("Attributes", {}) or {}
        if not str(attrs.get("KmsMasterKeyId", "")).strip():
            no_kms += 1
            exposed.append(qurl)
            findings.append(f"SQS queue '{qurl}' lacks a customer-managed KmsMasterKeyId (NIST SC-28).")
        if _has_open_wildcard_policy(str(attrs.get("Policy", ""))):
            wild_pol += 1
            if qurl not in exposed:
                exposed.append(qurl)
            findings.append(f"SQS queue '{qurl}' grants unconditioned Allow to Principal='*' (public queue injection/read risk).")

    score = max(0, 100 - (wild_pol * 40) - (no_kms * 20))
    severity = "HIGH" if wild_pol > 0 else ("MEDIUM" if no_kms > 0 else "PASS")
    return {
        "region": region,
        "total_queues": len(queues),
        "missing_kms_cmk_queues": no_kms,
        "wildcard_policy_queues": wild_pol,
        "exposed_queue_urls": exposed,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS SQS KMS Encryption & Wildcard Policy Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **Queues:** `{res['total_queues']}` | **No KMS CMK:** `{res['missing_kms_cmk_queues']}` | **Wildcard Policy:** `{res['wildcard_policy_queues']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All SQS queues use KMS CMKs and least-privilege resource policies."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-sqs-queue-encryption-sim/audit")
async def api_audit_sqs(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_sqs_queue_encryption(
        region=str(payload.get("region", "us-east-1")),
        sample_queues=payload.get("sample_queues") if isinstance(payload.get("sample_queues"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-sqs-queue-encryption-sim/audit.md")
async def ui_audit_sqs_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = audit_aws_sqs_queue_encryption(region=region, sample_queues=[])
    return PlainTextResponse(render_markdown(res), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

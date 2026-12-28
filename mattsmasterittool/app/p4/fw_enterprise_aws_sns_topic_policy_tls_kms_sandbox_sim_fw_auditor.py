"""AWS SNS Topic Resource Policy Wildcard, TLS & KMS Perimeter Auditor (sandbox Moto sim, FWV238B)."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited (sandbox)", "text"),
    ("topic_count", "Total SNS topics audited", "int"),
    ("unencrypted_count", "SNS topics without KmsMasterKeyId encryption", "int"),
    ("wildcard_policy_count", "SNS topics with unrestricted Principal=* Allow statements", "int"),
    ("tls_policy_missing_count", "SNS topics lacking aws:SecureTransport=false Deny policy", "int"),
    ("finding_count", "Total SNS perimeter security findings", "int"),
    ("posture_score", "SNS perimeter posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("environment_tier", "Verification tier label (sandbox)", "text"),
]


def _inspect_sns_policy(policy_str: str | None) -> tuple[bool, bool]:
    if not policy_str:
        return False, False
    try:
        doc = json.loads(policy_str)
    except Exception:
        return False, False
    stmts = doc.get("Statement") or []
    if isinstance(stmts, dict):
        stmts = [stmts]
    wildcard_allow = False
    tls_deny = False
    for st in stmts:
        eff = str(st.get("Effect", "")).lower()
        prin = st.get("Principal")
        cond = st.get("Condition") or {}
        is_star = prin == "*" or (isinstance(prin, dict) and (prin.get("AWS") == "*" or prin.get("AWS") == ["*"]))
        if eff == "allow" and is_star and not cond:
            wildcard_allow = True
        if eff == "deny":
            b = cond.get("Bool") or {}
            val = b.get("aws:SecureTransport")
            if val is False or str(val).lower() == "false":
                tls_deny = True
    return wildcard_allow, tls_deny


def audit_aws_sns_topic_policy_tls_kms(
    sns_client: Any = None,
    region: str = "us-east-1",
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    topics: list[dict[str, Any]] = []

    if snapshot is not None:
        topics = list(snapshot.get("Topics") or [])
    elif sns_client is not None:
        raw_topics = (sns_client.list_topics() or {}).get("Topics") or []
        for t in raw_topics:
            arn = str(t.get("TopicArn", ""))
            attrs = (sns_client.get_topic_attributes(TopicArn=arn) or {}).get("Attributes") or {}
            topics.append({"TopicArn": arn, "Attributes": attrs})

    unenc = 0
    wildcard_cnt = 0
    tls_missing = 0

    for t in topics:
        arn = str(t.get("TopicArn", "unknown"))
        attrs = t.get("Attributes") or {}
        if not str(attrs.get("KmsMasterKeyId", "")).strip():
            unenc += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SC-28-SNS-UNENCRYPTED",
                "detail": f"SNS topic {arn} does not configure KmsMasterKeyId for KMS encryption at rest.",
                "remediation": "Configure a customer-managed KMS key on the SNS topic.",
            })
        wc, tls_ok = _inspect_sns_policy(attrs.get("Policy"))
        if wc:
            wildcard_cnt += 1
            findings.append({
                "severity": "critical",
                "control": "CIS-AWS-SNS-WILDCARD-POLICY",
                "detail": f"SNS topic {arn} allows Principal=* without Condition restrictions.",
                "remediation": "Restrict SNS topic policy Principal to explicit account/org ARNs with aws:PrincipalOrgID.",
            })
        if not tls_ok:
            tls_missing += 1
            findings.append({
                "severity": "high",
                "control": "NIST-SC-8-SNS-TLS-POLICY-MISSING",
                "detail": f"SNS topic {arn} policy does not deny requests where aws:SecureTransport is false.",
                "remediation": "Add a Deny statement when Bool aws:SecureTransport is false.",
            })

    deduction = sum(30 if f["severity"] == "critical" else 20 for f in findings)
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "region": region,
        "topic_count": len(topics),
        "unencrypted_count": unenc,
        "wildcard_policy_count": wildcard_cnt,
        "tls_policy_missing_count": tls_missing,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "environment_tier": "sandbox",
        "findings": findings,
    }


@router.post("/api/v1/network/aws-sns-topic-policy-tls-kms-sandbox/audit")
async def api_audit_aws_sns_topic_policy_tls_kms(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    region = str(payload.get("region") or "us-east-1")
    snapshot = payload.get("snapshot") if isinstance(payload.get("snapshot"), dict) else {}
    return audit_aws_sns_topic_policy_tls_kms(region=region, snapshot=snapshot)


def register(app, T=None):
    app.include_router(router)

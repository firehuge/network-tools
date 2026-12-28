"""AWS KMS Customer-Managed Key Policy Wildcard & Rotation Perimeter Auditor (sandbox Moto sim, FWV239D)."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited (sandbox)", "text"),
    ("key_count", "Total customer-managed KMS keys audited", "int"),
    ("rotation_disabled_count", "KMS keys without automatic annual rotation enabled", "int"),
    ("wildcard_policy_count", "KMS keys with unrestricted Principal=* Allow statements", "int"),
    ("finding_count", "Total KMS perimeter key-hygiene findings", "int"),
    ("posture_score", "KMS key-hygiene posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("environment_tier", "Verification tier label (sandbox)", "text"),
]


def _kms_policy_has_wildcard(policy_str: str | None) -> bool:
    if not policy_str:
        return False
    try:
        doc = json.loads(policy_str)
    except Exception:
        return False
    stmts = doc.get("Statement") or []
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st in stmts:
        if str(st.get("Effect", "")).lower() != "allow":
            continue
        prin = st.get("Principal")
        cond = st.get("Condition") or {}
        is_star = prin == "*" or (isinstance(prin, dict) and (prin.get("AWS") == "*" or prin.get("AWS") == ["*"]))
        if is_star and not cond:
            return True
    return False


def audit_aws_kms_key_policy_rotation(
    kms_client: Any = None,
    region: str = "us-east-1",
    snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    keys: list[dict[str, Any]] = []

    if snapshot is not None:
        keys = list(snapshot.get("Keys") or [])
    elif kms_client is not None:
        raw_keys = (kms_client.list_keys() or {}).get("Keys") or []
        for k in raw_keys:
            kid = str(k.get("KeyId", ""))
            if not kid:
                continue
            meta = (kms_client.describe_key(KeyId=kid) or {}).get("KeyMetadata") or {}
            if str(meta.get("KeyManager", "CUSTOMER")).upper() != "CUSTOMER":
                continue
            try:
                rot = bool((kms_client.get_key_rotation_status(KeyId=kid) or {}).get("KeyRotationEnabled", False))
            except Exception:
                rot = False
            try:
                pol = (kms_client.get_key_policy(KeyId=kid, PolicyName="default") or {}).get("Policy")
            except Exception:
                pol = None
            keys.append({"KeyId": kid, "KeyRotationEnabled": rot, "Policy": pol})

    rot_off = 0
    wc_cnt = 0

    for k in keys:
        kid = str(k.get("KeyId", "unknown"))
        if not bool(k.get("KeyRotationEnabled", False)):
            rot_off += 1
            findings.append({
                "severity": "high",
                "control": "CIS-AWS-KMS-ROTATION-DISABLED",
                "detail": f"KMS key {kid} does not have automatic annual key rotation enabled.",
                "remediation": "Enable automatic key rotation on the customer-managed KMS key.",
            })
        if _kms_policy_has_wildcard(k.get("Policy")):
            wc_cnt += 1
            findings.append({
                "severity": "critical",
                "control": "NIST-AC-3-KMS-WILDCARD-POLICY",
                "detail": f"KMS key {kid} policy allows Principal=* without Condition restrictions.",
                "remediation": "Restrict KMS key policy Principal to explicit IAM roles/accounts.",
            })

    deduction = sum(30 if f["severity"] == "critical" else 20 for f in findings)
    score = max(0, 100 - deduction)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"

    return {
        "region": region,
        "key_count": len(keys),
        "rotation_disabled_count": rot_off,
        "wildcard_policy_count": wc_cnt,
        "finding_count": len(findings),
        "posture_score": score,
        "grade": grade,
        "environment_tier": "sandbox",
        "findings": findings,
    }


@router.post("/api/v1/network/aws-kms-key-policy-rotation-sandbox/audit")
async def api_audit_aws_kms_key_policy_rotation(request: Request):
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
    return audit_aws_kms_key_policy_rotation(region=region, snapshot=snapshot)


def register(app, T=None):
    app.include_router(router)

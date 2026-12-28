"""AWS IAM Group Inline Policy & Empty Group Hygiene Auditor (sandbox Moto).

Audits IAM groups via iam.list_groups, iam.list_group_policies, iam.get_group_policy,
and iam.get_group for inline wildcard admin policies (CIS AWS 1.16) and empty/orphaned groups.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("group_name", "IAM Group name", "text"),
    ("member_count", "Number of IAM users in the group", "int"),
    ("inline_policy_count", "Number of inline policies attached to the group", "int"),
    ("wildcard_admin_inline", "Whether any inline policy grants Action=* on Resource=*", "bool"),
    ("is_empty_group", "Whether the IAM group has zero member users", "bool"),
    ("risk_level", "Overall IAM group governance risk level", "enum"),
    ("findings", "List of IAM group policy and membership findings", "list"),
]


def _has_wildcard_admin(doc: Any) -> bool:
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except Exception:
            return False
    if not isinstance(doc, dict):
        return False
    stmts = doc.get("Statement") or []
    if isinstance(stmts, dict):
        stmts = [stmts]
    for st in stmts:
        if not isinstance(st, dict) or str(st.get("Effect") or "").lower() != "allow":
            continue
        actions = st.get("Action") or []
        resources = st.get("Resource") or []
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]
        if ("*" in actions) and ("*" in resources):
            return True
    return False


def evaluate_iam_groups(groups: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in groups:
        name = str(item.get("group_name") or "")
        members = int(item.get("member_count") or 0)
        inline_docs = list(item.get("inline_policies") or [])
        findings: list[str] = []

        wildcard_admin = any(_has_wildcard_admin(p) for p in inline_docs)
        is_empty = members == 0

        if wildcard_admin:
            findings.append("IAM group inline policy grants full wildcard admin privileges (Action='*' on Resource='*')")
        elif inline_docs:
            findings.append(f"IAM group uses {len(inline_docs)} inline policy(ies); prefer versioned managed policies")
        if is_empty:
            findings.append("Empty/orphaned IAM group has zero member users")

        if wildcard_admin:
            risk = "high"
        elif inline_docs or is_empty:
            risk = "medium"
        else:
            risk = "pass"

        rows.append(
            {
                "group_name": name,
                "member_count": members,
                "inline_policy_count": len(inline_docs),
                "wildcard_admin_inline": wildcard_admin,
                "is_empty_group": is_empty,
                "risk_level": risk,
                "findings": findings,
            }
        )

    return {
        "auditor": "fw_enterprise_aws_iam_group_hygiene_sim",
        "mode": "sandbox",
        "group_count": len(rows),
        "wildcard_admin_count": sum(1 for r in rows if r["wildcard_admin_inline"]),
        "empty_group_count": sum(1 for r in rows if r["is_empty_group"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_iam_groups(iam_client: Any) -> dict[str, Any]:
    grps = list(iam_client.list_groups().get("Groups") or [])
    records: list[dict[str, Any]] = []
    for g in grps:
        name = str(g.get("GroupName") or "")
        users = list(iam_client.get_group(GroupName=name).get("Users") or [])
        pol_names = list(iam_client.list_group_policies(GroupName=name).get("PolicyNames") or [])
        docs = [iam_client.get_group_policy(GroupName=name, PolicyName=pn).get("PolicyDocument") for pn in pol_names]
        records.append({"group_name": name, "member_count": len(users), "inline_policies": docs})
    return evaluate_iam_groups(records)


@router.post("/api/v1/network/aws-iam-group-hygiene/audit")
async def api_aws_iam_group_hygiene_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    groups = payload.get("groups")
    if isinstance(groups, list):
        return JSONResponse(evaluate_iam_groups(groups))
    return JSONResponse(evaluate_iam_groups([]))


@router.get("/network/aws-iam-group-hygiene/export.md")
async def ui_aws_iam_group_hygiene_export(request: Request) -> PlainTextResponse:
    md = (
        "# AWS IAM Group Inline Policy & Orphan Hygiene Auditor (sandbox)\n\n"
        "Audits IAM groups for wildcard inline admin policies and empty/orphaned group sprawl.\n"
    )
    return PlainTextResponse(md, media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

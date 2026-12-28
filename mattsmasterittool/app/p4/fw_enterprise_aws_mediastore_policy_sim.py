"""AWS Elemental MediaStore Container Policy Auditor (sandbox Moto).

Audits MediaStore containers via mediastore.list_containers and
mediastore.get_container_policy for container policies that allow a wildcard
principal, and for containers that have no container policy.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("container_name", "MediaStore container name", "text"),
    ("policy_present", "Whether the container has a container policy", "bool"),
    ("public_principal", "Whether an Allow statement grants a wildcard principal", "bool"),
    ("risk_level", "Overall MediaStore container policy risk level", "enum"),
    ("findings", "List of MediaStore container policy findings", "list"),
]


def _principal_wildcard(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for val in principal.values():
            if val == "*" or (isinstance(val, list) and "*" in val):
                return True
    if isinstance(principal, list):
        return "*" in principal
    return False


def evaluate_mediastore_containers(containers: list[dict[str, Any]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in containers:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or item.get("container_name") or "")
        raw = item.get("Policy") if "Policy" in item else item.get("policy")
        present = raw not in (None, "")
        doc: Any = raw
        if isinstance(raw, str):
            try:
                doc = json.loads(raw)
            except Exception:
                doc = {}
        stmts: list[Any] = []
        if isinstance(doc, dict):
            s = doc.get("Statement")
            stmts = s if isinstance(s, list) else ([s] if isinstance(s, dict) else [])
        public = False
        for st in stmts:
            if isinstance(st, dict) and str(st.get("Effect") or "").lower() == "allow" and _principal_wildcard(st.get("Principal")):
                if not st.get("Condition"):
                    public = True

        findings: list[str] = []
        if public:
            findings.append(f"MediaStore container '{name}' policy allows a wildcard principal without conditions")
        if not present:
            findings.append(f"MediaStore container '{name}' has no container policy")

        if public:
            risk = "high"
        elif not present:
            risk = "medium"
        else:
            risk = "pass"

        rows.append({
            "container_name": name,
            "policy_present": present,
            "public_principal": public,
            "risk_level": risk,
            "findings": findings,
        })

    return {
        "auditor": "fw_enterprise_aws_mediastore_policy_sim",
        "mode": "sandbox",
        "container_count": len(rows),
        "public_container_count": sum(1 for r in rows if r["public_principal"]),
        "high_risk_count": sum(1 for r in rows if r["risk_level"] == "high"),
        "results": rows,
    }


def audit_aws_mediastore_containers(mediastore_client: Any) -> dict[str, Any]:
    detailed: list[dict[str, Any]] = []
    for c in mediastore_client.list_containers().get("Containers", []):
        name = c.get("Name")
        policy = None
        if name:
            try:
                policy = mediastore_client.get_container_policy(ContainerName=name).get("Policy")
            except Exception:
                policy = None
        detailed.append({"Name": name, "Policy": policy})
    return evaluate_mediastore_containers(detailed)


@router.post("/api/v1/network/aws-mediastore-policy/audit")
async def api_aws_mediastore_policy_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    containers = payload.get("containers") if isinstance(payload, dict) and isinstance(payload.get("containers"), list) else []
    return JSONResponse(evaluate_mediastore_containers(containers))


@router.get("/network/aws-mediastore-policy/report.md")
async def ui_aws_mediastore_policy_markdown() -> PlainTextResponse:
    sample = evaluate_mediastore_containers([
        {"Name": "media-private", "Policy": {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:role/media-reader"}, "Action": "mediastore:GetObject", "Resource": "*"}]}}
    ])
    lines = ["# AWS MediaStore Container Policy Audit (sandbox)", "", "| Container | Policy | Public Principal | Risk |", "| --- | --- | --- | --- |"]
    for r in sample["results"]:
        lines.append(f"| {r['container_name']} | {r['policy_present']} | {r['public_principal']} | {r['risk_level']} |")
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

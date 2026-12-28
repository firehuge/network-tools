"""FWV241B: AWS IAM Managed Policy & Role Trust Perimeter Auditor (sandbox-verified).

Audits customer-managed IAM policies for full wildcard admin statements
(``Action: *`` + ``Resource: *``) and IAM roles for wildcard trust principals.
"""
from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("policies_audited", "Total customer-managed IAM policies inspected", "int"),
    ("roles_audited", "Total IAM roles inspected", "int"),
    ("wildcard_admin_policies", "Policies allowing Action:* on Resource:*", "int"),
    ("wildcard_trust_roles", "Roles with wildcard trust principal", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def audit_iam_perimeter_posture(
    policies: list[dict[str, Any]],
    roles: list[dict[str, Any]] | None = None,
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    wc_policies = 0
    wc_roles = 0

    for pol in policies:
        pname = str(pol.get("PolicyName") or "unnamed-policy")
        doc = pol.get("Document")
        if isinstance(doc, str):
            doc = json.loads(doc)
        if not isinstance(doc, dict):
            continue
        for st in _as_list(doc.get("Statement")):
            if not isinstance(st, dict):
                continue
            if str(st.get("Effect") or "").lower() != "allow":
                continue
            actions = _as_list(st.get("Action"))
            resources = _as_list(st.get("Resource"))
            if "*" in actions and "*" in resources:
                wc_policies += 1
                findings.append({
                    "resource": pname,
                    "code": "IAM_WILDCARD_ADMIN_POLICY",
                    "severity": "critical",
                    "detail": f"Customer-managed IAM policy {pname} grants Action:* on Resource:*.",
                    "remediation": "Replace wildcard admin policy with least-privilege scoped actions and ARNs.",
                })
                break

    role_list = roles or []
    for role in role_list:
        rname = str(role.get("RoleName") or "unnamed-role")
        tdoc = role.get("AssumeRolePolicyDocument")
        if isinstance(tdoc, str):
            tdoc = json.loads(tdoc)
        if not isinstance(tdoc, dict):
            continue
        for st in _as_list(tdoc.get("Statement")):
            if not isinstance(st, dict):
                continue
            if str(st.get("Effect") or "").lower() != "allow":
                continue
            princ = st.get("Principal")
            is_wc = princ == "*" or (isinstance(princ, dict) and ("*" in _as_list(princ.get("AWS"))))
            if is_wc:
                wc_roles += 1
                findings.append({
                    "resource": rname,
                    "code": "IAM_ROLE_WILDCARD_TRUST",
                    "severity": "critical",
                    "detail": f"IAM role {rname} trust policy allows wildcard principal '*'.",
                    "remediation": "Scope AssumeRolePolicyDocument Principal to explicit account/role ARNs.",
                })
                break

    sev = "critical" if (wc_policies > 0 or wc_roles > 0) else "pass"
    return {
        "schema": "mmit.fw.aws_iam_policy_perimeter.v1",
        "verification_tier": verification_tier,
        "policies_audited": len(policies),
        "roles_audited": len(role_list),
        "wildcard_admin_policies": wc_policies,
        "wildcard_trust_roles": wc_roles,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_iam_from_boto3(iam_client: Any) -> dict[str, Any]:
    pols: list[dict[str, Any]] = []
    for p in iam_client.list_policies(Scope="Local").get("Policies", []):
        ver = iam_client.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])
        pols.append({"PolicyName": p["PolicyName"], "Document": ver["PolicyVersion"]["Document"]})
    roles = iam_client.list_roles().get("Roles", [])
    return audit_iam_perimeter_posture(pols, roles, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# AWS IAM Policy & Role Trust Perimeter Audit",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Policies Audited:** {report['policies_audited']} (Wildcard Admin: {report['wildcard_admin_policies']})",
        f"- **Roles Audited:** {report['roles_audited']} (Wildcard Trust: {report['wildcard_trust_roles']})",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean IAM perimeter posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-iam-policy-perimeter/audit")
async def api_audit_iam_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    pols = payload.get("policies") if isinstance(payload.get("policies"), list) else []
    roles = payload.get("roles") if isinstance(payload.get("roles"), list) else []
    return JSONResponse(audit_iam_perimeter_posture(pols, roles))


@router.post("/network/aws-iam-policy-perimeter/audit.md")
async def ui_audit_iam_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    pols = payload.get("policies") if isinstance(payload.get("policies"), list) else []
    roles = payload.get("roles") if isinstance(payload.get("roles"), list) else []
    return PlainTextResponse(render_markdown(audit_iam_perimeter_posture(pols, roles)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

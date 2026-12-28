"""FWV245B: AWS SageMaker Notebook Direct-Internet, Root-Access & KMS Auditor (sandbox-verified).

Audits AWS SageMaker notebook instances for ``DirectInternetAccess == "Enabled"``,
root access enabled, and missing KMS CMK volume encryption.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("notebooks_audited", "Total SageMaker notebook instances inspected", "int"),
    ("direct_internet_notebooks", "Notebooks with DirectInternetAccess enabled", "int"),
    ("root_access_notebooks", "Notebooks allowing root access", "int"),
    ("unencrypted_notebooks", "Notebooks missing KmsKeyId encryption", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_sagemaker_notebooks_posture(
    notebooks: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    direct_inet = 0
    root_en = 0
    no_kms = 0

    for nb in notebooks:
        name = str(nb.get("NotebookInstanceName") or "unnamed-nb")
        if str(nb.get("DirectInternetAccess") or "Enabled").lower() == "enabled":
            direct_inet += 1
            findings.append({
                "resource": name,
                "code": "SAGEMAKER_DIRECT_INTERNET_ENABLED",
                "severity": "critical",
                "detail": f"SageMaker notebook {name} has DirectInternetAccess enabled.",
                "remediation": "Deploy notebooks inside private VPC subnets with DirectInternetAccess=Disabled.",
            })
        if str(nb.get("RootAccess") or "Enabled").lower() == "enabled":
            root_en += 1
            findings.append({
                "resource": name,
                "code": "SAGEMAKER_ROOT_ACCESS_ENABLED",
                "severity": "high",
                "detail": f"SageMaker notebook {name} permits root access.",
                "remediation": "Set RootAccess=Disabled on all SageMaker notebook instances.",
            })
        if not str(nb.get("KmsKeyId") or "").strip():
            no_kms += 1
            findings.append({
                "resource": name,
                "code": "SAGEMAKER_NO_KMS_KEY",
                "severity": "high",
                "detail": f"SageMaker notebook {name} has no KmsKeyId configured for EBS storage.",
                "remediation": "Encrypt SageMaker notebook volumes with a customer-managed KMS key.",
            })

    if direct_inet > 0:
        sev = "critical"
    elif root_en > 0 or no_kms > 0:
        sev = "high"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_sagemaker_notebook_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "notebooks_audited": len(notebooks),
        "direct_internet_notebooks": direct_inet,
        "root_access_notebooks": root_en,
        "unencrypted_notebooks": no_kms,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_sagemaker_from_boto3(sm_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in sm_client.list_notebook_instances().get("NotebookInstances", []):
        rows.append(sm_client.describe_notebook_instance(NotebookInstanceName=item["NotebookInstanceName"]))
    return audit_sagemaker_notebooks_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS SageMaker Notebook Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Notebooks Audited:** {report['notebooks_audited']}",
        f"- **Direct Internet:** {report['direct_internet_notebooks']} | **Root Access:** {report['root_access_notebooks']} | **No KMS:** {report['unencrypted_notebooks']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean SageMaker notebook posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-sagemaker-notebook-perimeter/audit")
async def api_audit_sagemaker_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    nbs = payload.get("notebooks") if isinstance(payload.get("notebooks"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_sagemaker_notebooks_posture(nbs, region=region))


@router.post("/network/aws-sagemaker-notebook-perimeter/audit.md")
async def ui_audit_sagemaker_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    nbs = payload.get("notebooks") if isinstance(payload.get("notebooks"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_sagemaker_notebooks_posture(nbs, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

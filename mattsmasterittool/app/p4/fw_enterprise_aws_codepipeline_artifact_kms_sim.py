"""FWV248B: AWS CodePipeline ArtifactStore KMS CMK Encryption Auditor (sandbox-verified).

Audits AWS CodePipeline pipelines for missing customer-managed KMS encryption
keys on ``artifactStore`` or ``artifactStores``.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("pipelines_audited", "Total CodePipeline pipelines inspected", "int"),
    ("no_cmk_pipelines", "Pipelines lacking KMS encryptionKey on artifactStore", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_codepipelines_posture(
    pipelines: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    no_cmk = 0

    for pl in pipelines:
        pname = str(pl.get("name") or "unnamed-pipeline")
        stores: list[dict[str, Any]] = []
        if isinstance(pl.get("artifactStore"), dict):
            stores.append(pl["artifactStore"])
        if isinstance(pl.get("artifactStores"), dict):
            stores.extend(v for v in pl["artifactStores"].values() if isinstance(v, dict))
        missing = not stores or any(
            not isinstance(st.get("encryptionKey"), dict) or not str(st["encryptionKey"].get("id") or "").strip()
            for st in stores
        )
        if missing:
            no_cmk += 1
            findings.append({
                "resource": pname,
                "code": "CODEPIPELINE_NO_KMS_CMK",
                "severity": "high",
                "detail": f"CodePipeline {pname} artifactStore does not specify a customer-managed KMS key.",
                "remediation": "Configure artifactStore.encryptionKey with type=KMS and a dedicated CMK.",
            })

    sev = "high" if no_cmk > 0 else "pass"
    return {
        "schema": "mmit.fw.aws_codepipeline_artifact_kms.v1",
        "verification_tier": verification_tier,
        "region": region,
        "pipelines_audited": len(pipelines),
        "no_cmk_pipelines": no_cmk,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_codepipeline_from_boto3(cp_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for item in cp_client.list_pipelines().get("pipelines", []):
        rows.append(cp_client.get_pipeline(name=item["name"])["pipeline"])
    return audit_codepipelines_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS CodePipeline Artifact KMS Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Pipelines Audited:** {report['pipelines_audited']} | **No CMK:** {report['no_cmk_pipelines']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean CodePipeline encryption posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-codepipeline-artifact-kms/audit")
async def api_audit_codepipeline(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    pls = payload.get("pipelines") if isinstance(payload.get("pipelines"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_codepipelines_posture(pls, region=region))


@router.post("/network/aws-codepipeline-artifact-kms/audit.md")
async def ui_audit_codepipeline_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    pls = payload.get("pipelines") if isinstance(payload.get("pipelines"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_codepipelines_posture(pls, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

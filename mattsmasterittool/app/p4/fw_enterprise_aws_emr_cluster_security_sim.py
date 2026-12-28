"""FWV244C: AWS EMR Cluster Security Configuration & Logging Auditor (sandbox-verified).

Audits AWS EMR clusters for missing ``SecurityConfiguration`` (at-rest and
in-transit TLS encryption) and missing ``LogUri`` audit logging.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("clusters_audited", "Total EMR clusters inspected", "int"),
    ("missing_security_config", "EMR clusters without a SecurityConfiguration", "int"),
    ("missing_log_uri", "EMR clusters without S3 LogUri configured", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_emr_clusters_posture(
    clusters: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    no_sec = 0
    no_log = 0

    for cl in clusters:
        cname = str(cl.get("Name") or cl.get("Id") or "unnamed-emr")
        if not str(cl.get("SecurityConfiguration") or "").strip():
            no_sec += 1
            findings.append({
                "resource": cname,
                "code": "EMR_NO_SECURITY_CONFIGURATION",
                "severity": "high",
                "detail": f"EMR cluster {cname} has no SecurityConfiguration attached.",
                "remediation": "Attach an EMR SecurityConfiguration enforcing KMS at-rest and TLS in-transit encryption.",
            })
        if not str(cl.get("LogUri") or "").strip():
            no_log += 1
            findings.append({
                "resource": cname,
                "code": "EMR_NO_LOG_URI",
                "severity": "medium",
                "detail": f"EMR cluster {cname} has no S3 LogUri configured for cluster logs.",
                "remediation": "Configure an encrypted S3 LogUri on every EMR cluster.",
            })

    if no_sec > 0:
        sev = "high"
    elif no_log > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_emr_cluster_security.v1",
        "verification_tier": verification_tier,
        "region": region,
        "clusters_audited": len(clusters),
        "missing_security_config": no_sec,
        "missing_log_uri": no_log,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_emr_from_boto3(emr_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for cl in emr_client.list_clusters().get("Clusters", []):
        rows.append(emr_client.describe_cluster(ClusterId=cl["Id"]).get("Cluster", {}))
    return audit_emr_clusters_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EMR Cluster Security Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Clusters Audited:** {report['clusters_audited']}",
        f"- **Missing SecurityConfig:** {report['missing_security_config']} | **Missing LogUri:** {report['missing_log_uri']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean EMR cluster security posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-emr-cluster-security/audit")
async def api_audit_emr_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    cls = payload.get("clusters") if isinstance(payload.get("clusters"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_emr_clusters_posture(cls, region=region))


@router.post("/network/aws-emr-cluster-security/audit.md")
async def ui_audit_emr_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    cls = payload.get("clusters") if isinstance(payload.get("clusters"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_emr_clusters_posture(cls, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""FWV245C: AWS DAX Cluster SSE & TLS Endpoint Encryption Auditor (sandbox-verified).

Audits AWS DynamoDB Accelerator (DAX) clusters for server-side encryption
(``SSEDescription.Status == "ENABLED"``) and in-transit TLS endpoint encryption
(``ClusterEndpointEncryptionType == "TLS"``).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("clusters_audited", "Total DAX clusters inspected", "int"),
    ("sse_disabled_clusters", "DAX clusters without at-rest SSE enabled", "int"),
    ("non_tls_clusters", "DAX clusters without in-transit TLS endpoint encryption", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_dax_clusters_posture(
    clusters: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    no_sse = 0
    no_tls = 0

    for cl in clusters:
        cname = str(cl.get("ClusterName") or "unnamed-dax")
        sse = cl.get("SSEDescription") if isinstance(cl.get("SSEDescription"), dict) else {}
        if str(sse.get("Status") or "DISABLED").upper() != "ENABLED":
            no_sse += 1
            findings.append({
                "resource": cname,
                "code": "DAX_SSE_DISABLED",
                "severity": "high",
                "detail": f"DAX cluster {cname} does not have at-rest SSE enabled.",
                "remediation": "Re-create the DAX cluster with SSESpecification Enabled=True.",
            })
        if str(cl.get("ClusterEndpointEncryptionType") or "NONE").upper() != "TLS":
            no_tls += 1
            findings.append({
                "resource": cname,
                "code": "DAX_IN_TRANSIT_TLS_DISABLED",
                "severity": "high",
                "detail": f"DAX cluster {cname} uses unencrypted endpoint transport instead of TLS.",
                "remediation": "Enable ClusterEndpointEncryptionType=TLS on DAX clusters.",
            })

    sev = "high" if (no_sse > 0 or no_tls > 0) else "pass"
    return {
        "schema": "mmit.fw.aws_dax_cluster_tls.v1",
        "verification_tier": verification_tier,
        "region": region,
        "clusters_audited": len(clusters),
        "sse_disabled_clusters": no_sse,
        "non_tls_clusters": no_tls,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_dax_from_boto3(dax_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    cls = dax_client.describe_clusters().get("Clusters", [])
    return audit_dax_clusters_posture(cls, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS DAX Cluster TLS & SSE Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Clusters Audited:** {report['clusters_audited']}",
        f"- **SSE Disabled:** {report['sse_disabled_clusters']} | **Non-TLS:** {report['non_tls_clusters']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean DAX cluster encryption posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-dax-cluster-tls/audit")
async def api_audit_dax_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    cls = payload.get("clusters") if isinstance(payload.get("clusters"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_dax_clusters_posture(cls, region=region))


@router.post("/network/aws-dax-cluster-tls/audit.md")
async def ui_audit_dax_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    cls = payload.get("clusters") if isinstance(payload.get("clusters"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_dax_clusters_posture(cls, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

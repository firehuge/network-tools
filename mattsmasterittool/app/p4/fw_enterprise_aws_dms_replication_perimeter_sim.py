"""FWV245D: AWS DMS Replication Instance Public-Access & HA Perimeter Auditor (sandbox-verified).

Audits AWS Database Migration Service (DMS) replication instances for
``PubliclyAccessible == True``, disabled Multi-AZ HA, and disabled
``AutoMinorVersionUpgrade``.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("instances_audited", "Total DMS replication instances inspected", "int"),
    ("public_instances", "DMS instances marked PubliclyAccessible=True", "int"),
    ("single_az_instances", "DMS instances without MultiAZ enabled", "int"),
    ("no_auto_upgrade_instances", "DMS instances without AutoMinorVersionUpgrade", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_dms_instances_posture(
    instances: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    pub = 0
    single_az = 0
    no_upg = 0

    for inst in instances:
        iid = str(inst.get("ReplicationInstanceIdentifier") or "unnamed-dms")
        if bool(inst.get("PubliclyAccessible")):
            pub += 1
            findings.append({
                "resource": iid,
                "code": "DMS_PUBLICLY_ACCESSIBLE",
                "severity": "critical",
                "detail": f"DMS replication instance {iid} is publicly accessible.",
                "remediation": "Set PubliclyAccessible=False and route database migrations privately via VPC/VPN.",
            })
        if not bool(inst.get("MultiAZ")):
            single_az += 1
            findings.append({
                "resource": iid,
                "code": "DMS_SINGLE_AZ",
                "severity": "medium",
                "detail": f"DMS replication instance {iid} does not have Multi-AZ HA enabled.",
                "remediation": "Enable MultiAZ on production DMS replication instances.",
            })
        if not bool(inst.get("AutoMinorVersionUpgrade")):
            no_upg += 1
            findings.append({
                "resource": iid,
                "code": "DMS_AUTO_MINOR_UPGRADE_OFF",
                "severity": "medium",
                "detail": f"DMS replication instance {iid} has AutoMinorVersionUpgrade disabled.",
                "remediation": "Enable AutoMinorVersionUpgrade for timely security patching.",
            })

    if pub > 0:
        sev = "critical"
    elif single_az > 0 or no_upg > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_dms_replication_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "instances_audited": len(instances),
        "public_instances": pub,
        "single_az_instances": single_az,
        "no_auto_upgrade_instances": no_upg,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_dms_from_boto3(dms_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    insts = dms_client.describe_replication_instances().get("ReplicationInstances", [])
    return audit_dms_instances_posture(insts, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS DMS Replication Instance Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Instances Audited:** {report['instances_audited']}",
        f"- **Public:** {report['public_instances']} | **Single-AZ:** {report['single_az_instances']} | **No Auto-Upgrade:** {report['no_auto_upgrade_instances']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean DMS replication posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-dms-replication-perimeter/audit")
async def api_audit_dms_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    insts = payload.get("instances") if isinstance(payload.get("instances"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_dms_instances_posture(insts, region=region))


@router.post("/network/aws-dms-replication-perimeter/audit.md")
async def ui_audit_dms_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    insts = payload.get("instances") if isinstance(payload.get("instances"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_dms_instances_posture(insts, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

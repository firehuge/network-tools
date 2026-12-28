"""FWV247D: AWS Config Recorder Coverage & Recording-Status Auditor (sandbox-verified).

Audits AWS Config configuration recorders for active recording, ``allSupported``
resource coverage, and ``includeGlobalResourceTypes`` for IAM/CloudFront drift.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("recorders_audited", "Total AWS Config recorders inspected", "int"),
    ("stopped_recorders", "Recorders not actively recording", "int"),
    ("partial_scope_recorders", "Recorders missing allSupported or includeGlobalResourceTypes", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_config_recorders_posture(
    recorders: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    stopped = 0
    partial = 0

    if not recorders:
        findings.append({
            "resource": region,
            "code": "AWS_CONFIG_NO_RECORDER",
            "severity": "high",
            "detail": f"No AWS Config recorder is configured in {region}.",
            "remediation": "Enable an AWS Config recorder covering all supported and global resource types.",
        })
    else:
        for rec in recorders:
            rname = str(rec.get("name") or "default")
            if not bool(rec.get("recording")):
                stopped += 1
                findings.append({
                    "resource": rname,
                    "code": "AWS_CONFIG_RECORDER_STOPPED",
                    "severity": "high",
                    "detail": f"AWS Config recorder {rname} is not actively recording.",
                    "remediation": "Start the AWS Config configuration recorder.",
                })
            rg = rec.get("recordingGroup") if isinstance(rec.get("recordingGroup"), dict) else {}
            if not bool(rg.get("allSupported")) or not bool(rg.get("includeGlobalResourceTypes")):
                partial += 1
                findings.append({
                    "resource": rname,
                    "code": "AWS_CONFIG_PARTIAL_SCOPE",
                    "severity": "medium",
                    "detail": f"AWS Config recorder {rname} does not record allSupported and global resource types.",
                    "remediation": "Set recordingGroup.allSupported=True and includeGlobalResourceTypes=True.",
                })

    if not recorders or stopped > 0:
        sev = "high"
    elif partial > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_config_recorder.v1",
        "verification_tier": verification_tier,
        "region": region,
        "recorders_audited": len(recorders),
        "stopped_recorders": stopped,
        "partial_scope_recorders": partial,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_config_from_boto3(cfg_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    recs = cfg_client.describe_configuration_recorders().get("ConfigurationRecorders", [])
    stats = {
        s.get("name"): bool(s.get("recording"))
        for s in cfg_client.describe_configuration_recorder_status().get("ConfigurationRecordersStatus", [])
    }
    merged = [{**r, "recording": stats.get(r.get("name"), False)} for r in recs]
    return audit_config_recorders_posture(merged, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Config Recorder Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Recorders Audited:** {report['recorders_audited']} | **Stopped:** {report['stopped_recorders']} | **Partial Scope:** {report['partial_scope_recorders']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean AWS Config recorder posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-config-recorder/audit")
async def api_audit_config_recorders(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    recs = payload.get("recorders") if isinstance(payload.get("recorders"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_config_recorders_posture(recs, region=region))


@router.post("/network/aws-config-recorder/audit.md")
async def ui_audit_config_recorders_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    recs = payload.get("recorders") if isinstance(payload.get("recorders"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_config_recorders_posture(recs, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

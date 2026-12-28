"""FWV242C: AWS Kinesis Data Streams Encryption & Retention Perimeter Auditor (sandbox-verified).

Audits AWS Kinesis Data Streams for server-side KMS encryption
(``EncryptionType == "KMS"``) and minimum retention hours.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("streams_audited", "Total Kinesis streams inspected", "int"),
    ("unencrypted_streams", "Streams without KMS encryption enabled", "int"),
    ("short_retention_streams", "Streams with retention below minimum hours", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_kinesis_streams_posture(
    streams: list[dict[str, Any]],
    region: str = "us-east-1",
    min_retention_hours: int = 48,
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    unenc = 0
    short_ret = 0

    for st in streams:
        name = str(st.get("StreamName") or "unnamed-stream")
        if str(st.get("EncryptionType") or "NONE").upper() != "KMS":
            unenc += 1
            findings.append({
                "resource": name,
                "code": "KINESIS_STREAM_UNENCRYPTED",
                "severity": "high",
                "detail": f"Kinesis stream {name} does not have KMS server-side encryption enabled.",
                "remediation": "Enable KMS server-side encryption with a customer-managed KMS key.",
            })
        ret = int(st.get("RetentionPeriodHours") or 0)
        if ret < min_retention_hours:
            short_ret += 1
            findings.append({
                "resource": name,
                "code": "KINESIS_SHORT_RETENTION",
                "severity": "medium",
                "detail": f"Kinesis stream {name} retention is {ret}h (minimum {min_retention_hours}h).",
                "remediation": f"Increase RetentionPeriodHours to at least {min_retention_hours} hours.",
            })

    if unenc > 0:
        sev = "high"
    elif short_ret > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_kinesis_stream_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "streams_audited": len(streams),
        "unencrypted_streams": unenc,
        "short_retention_streams": short_ret,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_kinesis_from_boto3(kin_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for sname in kin_client.list_streams().get("StreamNames", []):
        rows.append(kin_client.describe_stream_summary(StreamName=sname).get("StreamDescriptionSummary", {}))
    return audit_kinesis_streams_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Kinesis Data Streams Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Streams Audited:** {report['streams_audited']}",
        f"- **Unencrypted:** {report['unencrypted_streams']} | **Short Retention:** {report['short_retention_streams']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean Kinesis Data Streams posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-kinesis-stream-perimeter/audit")
async def api_audit_kinesis_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    streams = payload.get("streams") if isinstance(payload.get("streams"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_kinesis_streams_posture(streams, region=region))


@router.post("/network/aws-kinesis-stream-perimeter/audit.md")
async def ui_audit_kinesis_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    streams = payload.get("streams") if isinstance(payload.get("streams"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_kinesis_streams_posture(streams, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

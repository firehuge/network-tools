"""FWV242D: AWS Kinesis Data Firehose Encryption & Logging Perimeter Auditor (sandbox-verified).

Audits AWS Kinesis Data Firehose delivery streams for server-side KMS
encryption (``DeliveryStreamEncryptionConfiguration.Status == "ENABLED"``) and
destination encryption/logging configuration.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("delivery_streams_audited", "Total Firehose delivery streams inspected", "int"),
    ("unencrypted_delivery_streams", "Delivery streams without KMS encryption enabled", "int"),
    ("unlogged_destinations", "Delivery streams lacking CloudWatch error logging", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_firehose_posture(
    delivery_streams: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    unenc = 0
    unlogged = 0

    for ds in delivery_streams:
        name = str(ds.get("DeliveryStreamName") or "unnamed-firehose")
        enc = ds.get("DeliveryStreamEncryptionConfiguration")
        enc_ok = isinstance(enc, dict) and str(enc.get("Status") or "").upper() == "ENABLED"
        if not enc_ok:
            unenc += 1
            findings.append({
                "resource": name,
                "code": "FIREHOSE_SSE_DISABLED",
                "severity": "high",
                "detail": f"Firehose delivery stream {name} does not have KMS SSE enabled.",
                "remediation": "Enable server-side encryption with a customer-managed KMS key on the delivery stream.",
            })
        dests = ds.get("Destinations") or []
        has_cw_log = False
        for d in dests:
            if not isinstance(d, dict):
                continue
            for key in ("S3DestinationDescription", "ExtendedS3DestinationDescription"):
                sub = d.get(key)
                if isinstance(sub, dict):
                    cw = sub.get("CloudWatchLoggingOptions")
                    if isinstance(cw, dict) and bool(cw.get("Enabled")):
                        has_cw_log = True
        if dests and not has_cw_log:
            unlogged += 1
            findings.append({
                "resource": name,
                "code": "FIREHOSE_CW_LOGGING_DISABLED",
                "severity": "medium",
                "detail": f"Firehose delivery stream {name} destinations lack CloudWatch error logging.",
                "remediation": "Enable CloudWatchLoggingOptions on Firehose delivery destinations.",
            })

    if unenc > 0:
        sev = "high"
    elif unlogged > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_firehose_delivery_perimeter.v1",
        "verification_tier": verification_tier,
        "region": region,
        "delivery_streams_audited": len(delivery_streams),
        "unencrypted_delivery_streams": unenc,
        "unlogged_destinations": unlogged,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_firehose_from_boto3(fh_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for dname in fh_client.list_delivery_streams().get("DeliveryStreamNames", []):
        rows.append(fh_client.describe_delivery_stream(DeliveryStreamName=dname).get("DeliveryStreamDescription", {}))
    return audit_firehose_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS Kinesis Data Firehose Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Delivery Streams Audited:** {report['delivery_streams_audited']}",
        f"- **Unencrypted:** {report['unencrypted_delivery_streams']} | **Unlogged Destinations:** {report['unlogged_destinations']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean Kinesis Firehose posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-firehose-delivery-perimeter/audit")
async def api_audit_firehose_perimeter(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    streams = payload.get("delivery_streams") if isinstance(payload.get("delivery_streams"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_firehose_posture(streams, region=region))


@router.post("/network/aws-firehose-delivery-perimeter/audit.md")
async def ui_audit_firehose_perimeter_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    streams = payload.get("delivery_streams") if isinstance(payload.get("delivery_streams"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_firehose_posture(streams, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

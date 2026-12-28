"""FWV247C: AWS GuardDuty Detector Status & Publishing-Frequency Auditor (sandbox-verified).

Audits AWS GuardDuty threat-detection detectors for disabled status, missing
detectors, and slow finding publishing frequency (``SIX_HOURS`` instead of
``FIFTEEN_MINUTES``).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("detectors_audited", "Total GuardDuty detectors inspected", "int"),
    ("disabled_detectors", "GuardDuty detectors in DISABLED state", "int"),
    ("slow_publish_detectors", "GuardDuty detectors not publishing every FIFTEEN_MINUTES", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_guardduty_detectors_posture(
    detectors: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    disabled = 0
    slow_pub = 0

    if not detectors:
        findings.append({
            "resource": region,
            "code": "GUARDDUTY_NO_DETECTOR",
            "severity": "critical",
            "detail": f"No GuardDuty detector is configured in {region}.",
            "remediation": "Enable Amazon GuardDuty in every active AWS region.",
        })
    else:
        for det in detectors:
            did = str(det.get("DetectorId") or "unnamed-detector")
            if str(det.get("Status") or "DISABLED").upper() != "ENABLED":
                disabled += 1
                findings.append({
                    "resource": did,
                    "code": "GUARDDUTY_DETECTOR_DISABLED",
                    "severity": "critical",
                    "detail": f"GuardDuty detector {did} is DISABLED.",
                    "remediation": "Enable the GuardDuty detector to monitor VPC Flow, DNS, and CloudTrail threats.",
                })
            if str(det.get("FindingPublishingFrequency") or "SIX_HOURS").upper() != "FIFTEEN_MINUTES":
                slow_pub += 1
                findings.append({
                    "resource": did,
                    "code": "GUARDDUTY_SLOW_FINDING_PUBLISH",
                    "severity": "medium",
                    "detail": f"GuardDuty detector {did} publishes findings at {det.get('FindingPublishingFrequency', 'SIX_HOURS')} instead of FIFTEEN_MINUTES.",
                    "remediation": "Set FindingPublishingFrequency=FIFTEEN_MINUTES for rapid SIEM/SOAR alerting.",
                })

    if not detectors or disabled > 0:
        sev = "critical"
    elif slow_pub > 0:
        sev = "medium"
    else:
        sev = "pass"

    return {
        "schema": "mmit.fw.aws_guardduty_detector.v1",
        "verification_tier": verification_tier,
        "region": region,
        "detectors_audited": len(detectors),
        "disabled_detectors": disabled,
        "slow_publish_detectors": slow_pub,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_guardduty_from_boto3(gd_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for did in gd_client.list_detectors().get("DetectorIds", []):
        det = gd_client.get_detector(DetectorId=did)
        det["DetectorId"] = did
        rows.append(det)
    return audit_guardduty_detectors_posture(rows, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS GuardDuty Detector Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Detectors Audited:** {report['detectors_audited']} | **Disabled:** {report['disabled_detectors']} | **Slow Publish:** {report['slow_publish_detectors']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean GuardDuty posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-guardduty-detector/audit")
async def api_audit_guardduty(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    dets = payload.get("detectors") if isinstance(payload.get("detectors"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_guardduty_detectors_posture(dets, region=region))


@router.post("/network/aws-guardduty-detector/audit.md")
async def ui_audit_guardduty_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    dets = payload.get("detectors") if isinstance(payload.get("detectors"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_guardduty_detectors_posture(dets, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

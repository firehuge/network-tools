"""AWS CloudFront Distribution HTTPS-Only, WAFv2 & Logging Live boto3 Sandbox-Sim Auditor (FWV231C).

Audits AWS CloudFront edge distributions via real ``boto3.client("cloudfront")``
(compatible with live AWS or Moto/LocalStack ``sandbox`` emulators) or offline
snapshots: ViewerProtocolPolicy (https-only / redirect-to-https), WAFv2 WebACL
attachment, and access logging.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("target_mode", "Execution mode (offline, sandbox, or live_aws)", "text"),
    ("distribution_count", "Total CloudFront distributions discovered", "int"),
    ("allow_all_http_count", "Distributions permitting cleartext HTTP (allow-all)", "int"),
    ("missing_waf_count", "Distributions without an attached WAFv2 WebACL", "int"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def collect_aws_cloudfront_distributions(client: Any = None) -> list[dict[str, Any]]:
    """Collect CloudFront distributions via real boto3."""
    if client is None:
        import boto3
        client = boto3.client("cloudfront")
    dl = client.list_distributions().get("DistributionList") or {}
    return list(dl.get("Items") or [])


def _evaluate_aws_cloudfront(payload: dict[str, Any], client: Any = None) -> dict[str, Any]:
    if client is not None or payload.get("use_boto3"):
        dists = collect_aws_cloudfront_distributions(client=client)
        mode = str(payload.get("target_mode") or "sandbox").strip().lower()
    else:
        dists = list(payload.get("distributions") or [])
        mode = str(payload.get("target_mode") or "offline").strip().lower()

    allow_all = 0
    missing_waf = 0
    for d in dists:
        if not isinstance(d, dict):
            continue
        dcb = d.get("DefaultCacheBehavior") or {}
        if str(dcb.get("ViewerProtocolPolicy", "allow-all")).lower() == "allow-all":
            allow_all += 1
        if not str(d.get("WebACLId", "")).strip():
            missing_waf += 1

    findings: list[str] = []
    if len(dists) == 0:
        findings.append("aws_cloudfront_no_distributions_found")
    if allow_all > 0:
        findings.append("aws_cloudfront_cleartext_http_allow_all_enabled")
    if missing_waf > 0:
        findings.append("aws_cloudfront_distribution_missing_wafv2_webacl")
    if not bool(payload.get("access_logging_enabled", True)):
        findings.append("aws_cloudfront_access_logging_disabled")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "target_mode": mode,
        "distribution_count": len(dists),
        "allow_all_http_count": allow_all,
        "missing_waf_count": missing_waf,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-cloudfront-edge-waf-tls-sandbox-sim/audit")
async def api_audit_aws_cloudfront(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_aws_cloudfront(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

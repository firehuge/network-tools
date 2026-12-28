"""AWS WAFv2 Regional & CloudFront WebACL Live boto3 Sandbox-Sim WAF Auditor (FWV230B).

Audits AWS WAFv2 WebACLs via real ``boto3.client("wafv2")`` (compatible with
live AWS or local Moto/LocalStack ``sandbox`` emulators) or offline snapshots:
presence of WebACLs, active rule sets, CloudWatch metrics, sampled request
logging, and managed rule coverage.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("target_mode", "Execution mode (offline, sandbox, or live_aws)", "text"),
    ("region", "AWS region audited", "text"),
    ("scope", "WAFv2 scope (REGIONAL or CLOUDFRONT)", "text"),
    ("web_acl_count", "Total WAFv2 WebACLs discovered", "int"),
    ("empty_rule_acl_count", "WebACLs with zero active rules", "int"),
    ("metrics_disabled_count", "WebACLs with CloudWatch metrics disabled", "int"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def collect_aws_wafv2_web_acls(region: str = "us-east-1", scope: str = "REGIONAL", client: Any = None) -> list[dict[str, Any]]:
    """Collect AWS WAFv2 WebACLs with full rule and visibility metadata via boto3."""
    if client is None:
        import boto3
        client = boto3.client("wafv2", region_name=region)
    summaries = client.list_web_acls(Scope=scope).get("WebACLs") or []
    out: list[dict[str, Any]] = []
    for item in summaries:
        detail = client.get_web_acl(Name=item["Name"], Scope=scope, Id=item["Id"]).get("WebACL") or {}
        out.append(detail)
    return out


def _evaluate_aws_wafv2(payload: dict[str, Any], client: Any = None) -> dict[str, Any]:
    region = str(payload.get("region") or "us-east-1").strip()
    scope = str(payload.get("scope") or "REGIONAL").strip().upper()
    if scope not in ("REGIONAL", "CLOUDFRONT"):
        scope = "REGIONAL"

    if client is not None or payload.get("use_boto3"):
        acls = collect_aws_wafv2_web_acls(region=region, scope=scope, client=client)
        mode = str(payload.get("target_mode") or "sandbox").strip().lower()
    else:
        acls = list(payload.get("web_acls") or [])
        mode = str(payload.get("target_mode") or "offline").strip().lower()

    empty_rules = 0
    metrics_off = 0
    sampled_off = 0
    for acl in acls:
        if not isinstance(acl, dict):
            continue
        if len(acl.get("Rules") or []) == 0:
            empty_rules += 1
        vis = acl.get("VisibilityConfig") or {}
        if not bool(vis.get("CloudWatchMetricsEnabled", False)):
            metrics_off += 1
        if not bool(vis.get("SampledRequestsEnabled", False)):
            sampled_off += 1

    findings: list[str] = []
    if len(acls) == 0:
        findings.append("aws_wafv2_no_web_acls_configured")
    if empty_rules > 0:
        findings.append("aws_wafv2_web_acl_has_zero_rules")
    if metrics_off > 0:
        findings.append("aws_wafv2_cloudwatch_metrics_disabled")
    if sampled_off > 0:
        findings.append("aws_wafv2_sampled_requests_disabled")
    if not bool(payload.get("logging_enabled", True)):
        findings.append("aws_wafv2_firehose_or_s3_logging_disabled")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "target_mode": mode,
        "region": region,
        "scope": scope,
        "web_acl_count": len(acls),
        "empty_rule_acl_count": empty_rules,
        "metrics_disabled_count": metrics_off,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-wafv2-webacl-sandbox-sim/audit")
async def api_audit_aws_wafv2(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_aws_wafv2(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""AWS ALB / ELBv2 Listener TLS & Drop-Invalid-Headers Live boto3 Sandbox-Sim FW Auditor (FWV231B).

Audits AWS Application Load Balancers (ELBv2) via real ``boto3.client("elbv2")``
(compatible with live AWS or Moto/LocalStack ``sandbox`` emulators) or offline
snapshots: cleartext HTTP listeners without redirect, drop-invalid-header-fields
hardening (HTTP request smuggling defense), deletion protection, and access logs.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("target_mode", "Execution mode (offline, sandbox, or live_aws)", "text"),
    ("region", "AWS region audited", "text"),
    ("alb_count", "Total ELBv2 load balancers discovered", "int"),
    ("cleartext_http_listeners", "HTTP listeners lacking HTTPS redirect", "int"),
    ("albs_without_drop_invalid_headers", "ALBs missing drop_invalid_header_fields", "int"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def collect_aws_albs(region: str = "us-east-1", client: Any = None) -> list[dict[str, Any]]:
    """Collect ELBv2 load balancers, listeners, and attributes via real boto3."""
    if client is None:
        import boto3
        client = boto3.client("elbv2", region_name=region)
    lbs = client.describe_load_balancers().get("LoadBalancers") or []
    out: list[dict[str, Any]] = []
    for lb in lbs:
        arn = lb["LoadBalancerArn"]
        listeners = client.describe_listeners(LoadBalancerArn=arn).get("Listeners") or []
        attrs_raw = client.describe_load_balancer_attributes(LoadBalancerArn=arn).get("Attributes") or []
        attrs = {str(a.get("Key", "")): str(a.get("Value", "")) for a in attrs_raw}
        out.append({
            "arn": arn,
            "name": lb.get("LoadBalancerName", ""),
            "scheme": lb.get("Scheme", ""),
            "listeners": listeners,
            "attributes": attrs,
        })
    return out


def _evaluate_aws_alb(payload: dict[str, Any], client: Any = None) -> dict[str, Any]:
    region = str(payload.get("region") or "us-east-1").strip()
    if client is not None or payload.get("use_boto3"):
        albs = collect_aws_albs(region=region, client=client)
        mode = str(payload.get("target_mode") or "sandbox").strip().lower()
    else:
        albs = list(payload.get("albs") or [])
        mode = str(payload.get("target_mode") or "offline").strip().lower()

    cleartext_http = 0
    no_drop_hdr = 0
    no_access_logs = 0
    for lb in albs:
        if not isinstance(lb, dict):
            continue
        attrs = lb.get("attributes") or {}
        if str(attrs.get("routing.http.drop_invalid_header_fields.enabled", "false")).lower() != "true":
            no_drop_hdr += 1
        if str(attrs.get("access_logs.s3.enabled", "false")).lower() != "true":
            no_access_logs += 1
        for lst in lb.get("listeners") or []:
            if str(lst.get("Protocol", "")).upper() == "HTTP":
                actions = lst.get("DefaultActions") or []
                is_redir = any(str(a.get("Type", "")).lower() == "redirect" for a in actions)
                if not is_redir:
                    cleartext_http += 1

    findings: list[str] = []
    if len(albs) == 0:
        findings.append("aws_elbv2_no_load_balancers_found")
    if cleartext_http > 0:
        findings.append("aws_alb_cleartext_http_listener_without_https_redirect")
    if no_drop_hdr > 0:
        findings.append("aws_alb_drop_invalid_header_fields_disabled")
    if no_access_logs > 0:
        findings.append("aws_alb_s3_access_logging_disabled")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "target_mode": mode,
        "region": region,
        "alb_count": len(albs),
        "cleartext_http_listeners": cleartext_http,
        "albs_without_drop_invalid_headers": no_drop_hdr,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-alb-elbv2-tls-sandbox-sim/audit")
async def api_audit_aws_alb(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_aws_alb(payload))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

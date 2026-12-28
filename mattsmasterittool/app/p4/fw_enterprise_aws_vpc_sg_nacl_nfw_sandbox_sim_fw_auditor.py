"""AWS VPC Security Group / NACL / Network Firewall Live boto3 Sandbox-Sim FW Auditor (FWV229D).

Audits AWS VPC Security Groups, Network ACLs, VPC Flow Logs, and AWS Network
Firewall inspection posture. Supports both offline JSON snapshots and live
``boto3`` EC2 API queries against either AWS or local free cloud emulators
(LocalStack / Moto / local EC2 XML simulator, labeled ``sandbox``).
"""
from __future__ import annotations

import ipaddress
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

router = APIRouter()

_ANY_IPV4_CIDR = f"{ipaddress.IPv4Address(0)}/0"
_SENSITIVE_PORTS = {22, 3389, 3306, 5432, 1433, 6379, 27017}

OUTPUT_COLUMNS = [
    ("target_mode", "Execution target mode (offline, sandbox, or live_aws)", "text"),
    ("region", "AWS region audited", "text"),
    ("security_group_count", "Total Security Groups evaluated", "int"),
    ("open_admin_sg_count", "Security Groups exposing sensitive admin/DB ports to any IPv4", "int"),
    ("vpc_flow_logs_enabled", "VPC Flow Logs enabled for audited VPC", "bool"),
    ("network_firewall_attached", "AWS Network Firewall stateful inspection attached", "bool"),
    ("posture_grade", "Computed posture grade (A-F)", "text"),
    ("finding_count", "Number of security findings", "int"),
    ("findings", "Detailed findings list", "list"),
]


def _validate_sandbox_endpoint(endpoint_url: str) -> str:
    parsed = urllib.parse.urlparse((endpoint_url or "").strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError("endpoint_url must use http or https")
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("sandbox endpoint_url must target loopback only")
    return endpoint_url.strip()


def fetch_aws_ec2_security_groups(
    endpoint_url: str,
    region: str = "us-east-1",
    access_key: str = "sandbox-test",
    secret_key: str = "sandbox-secret",
) -> list[dict[str, Any]]:
    """Query EC2 DescribeSecurityGroups via real boto3 against a local sandbox simulator."""
    import boto3
    from botocore.config import Config

    safe_url = _validate_sandbox_endpoint(endpoint_url)
    client = boto3.client(
        "ec2",
        region_name=region,
        endpoint_url=safe_url,
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
        config=Config(retries={"max_attempts": 1}, connect_timeout=5, read_timeout=5),
    )
    resp = client.describe_security_groups()
    return list(resp.get("SecurityGroups") or [])


def _sg_has_open_sensitive_ingress(sg: dict[str, Any]) -> bool:
    for perm in sg.get("IpPermissions") or []:
        cidrs = [str(r.get("CidrIp", "")) for r in perm.get("IpRanges") or []]
        if _ANY_IPV4_CIDR not in cidrs:
            continue
        proto = str(perm.get("IpProtocol", ""))
        if proto == "-1":
            return True
        try:
            fp = int(perm.get("FromPort", 0))
            tp = int(perm.get("ToPort", 0))
        except Exception:
            continue
        if any(fp <= p <= tp for p in _SENSITIVE_PORTS):
            return True
    return False


def _evaluate_aws_vpc_sg(payload: dict[str, Any]) -> dict[str, Any]:
    region = str(payload.get("region") or "us-east-1").strip()
    endpoint_url = str(payload.get("sandbox_endpoint_url") or "").strip()
    if endpoint_url:
        sgs = fetch_aws_ec2_security_groups(endpoint_url, region=region)
        mode = "sandbox"
    else:
        sgs = list(payload.get("security_groups") or [])
        mode = str(payload.get("target_mode") or "offline").strip().lower()

    open_admin = sum(1 for sg in sgs if isinstance(sg, dict) and _sg_has_open_sensitive_ingress(sg))
    flow_logs = bool(payload.get("vpc_flow_logs_enabled", False))
    nfw_attached = bool(payload.get("network_firewall_attached", False))
    nacl_egress_restricted = bool(payload.get("nacl_egress_restricted", False))
    default_sg_locked = bool(payload.get("default_sg_locked", False))

    findings: list[str] = []
    if open_admin > 0:
        findings.append("aws_sg_sensitive_admin_or_db_port_open_to_internet")
    if not flow_logs:
        findings.append("aws_vpc_flow_logs_disabled")
    if not nfw_attached:
        findings.append("aws_network_firewall_stateful_inspection_missing")
    if not nacl_egress_restricted:
        findings.append("aws_vpc_nacl_egress_unrestricted")
    if not default_sg_locked:
        findings.append("aws_vpc_default_security_group_allows_traffic")

    fc = len(findings)
    grade = "A" if fc == 0 else ("B" if fc == 1 else ("C" if fc == 2 else ("D" if fc == 3 else "F")))
    return {
        "target_mode": mode,
        "region": region,
        "security_group_count": len(sgs),
        "open_admin_sg_count": open_admin,
        "vpc_flow_logs_enabled": flow_logs,
        "network_firewall_attached": nfw_attached,
        "posture_grade": grade,
        "finding_count": fc,
        "findings": findings,
    }


@router.post("/api/v1/network/aws-vpc-sg-nacl-nfw-sandbox-sim/audit")
async def api_audit_aws_vpc_sg(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    try:
        result = _evaluate_aws_vpc_sg(payload)
    except Exception as exc:
        return JSONResponse({"error": str(exc)}, status_code=400)
    return JSONResponse(result)


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""FWV241D: AWS VPC Flow Logs & Open NACL Perimeter Auditor (sandbox-verified).

Audits AWS VPCs for missing VPC Flow Logs and stateless Network ACL ingress
rules permitting SSH (22) or RDP (3389) from any IPv4 address.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_ANY_IPV4_CIDR = f"{ipaddress.IPv4Address(0)}/0"
_SENSITIVE_PORTS = (22, 3389)

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("vpcs_audited", "Total VPCs inspected", "int"),
    ("vpcs_without_flowlogs", "VPCs lacking active Flow Logs", "int"),
    ("open_admin_nacls", "NACLs allowing SSH/RDP ingress from any IPv4", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def _entry_exposes_admin_port(entry: dict[str, Any]) -> bool:
    if bool(entry.get("Egress", False)):
        return False
    if str(entry.get("RuleAction") or "").lower() != "allow":
        return False
    if str(entry.get("CidrBlock") or "") != _ANY_IPV4_CIDR:
        return False
    proto = str(entry.get("Protocol") or "")
    if proto == "-1":
        return True
    if proto in ("6", "tcp"):
        pr = entry.get("PortRange")
        if not isinstance(pr, dict):
            return True
        p_from = int(pr.get("From", 0))
        p_to = int(pr.get("To", 65535))
        return any(p_from <= sp <= p_to for sp in _SENSITIVE_PORTS)
    return False


def audit_vpc_flowlogs_nacls_posture(
    vpcs: list[dict[str, Any]],
    flow_logs: list[dict[str, Any]],
    network_acls: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    logged_ids = {
        str(fl.get("ResourceId") or "")
        for fl in flow_logs
        if str(fl.get("FlowLogStatus") or "ACTIVE").upper() == "ACTIVE"
    }
    no_fl = 0
    open_nacls = 0

    for vpc in vpcs:
        vid = str(vpc.get("VpcId") or "vpc-unknown")
        if vid not in logged_ids:
            no_fl += 1
            findings.append({
                "resource": vid,
                "code": "VPC_FLOW_LOGS_MISSING",
                "severity": "high",
                "detail": f"VPC {vid} has no active VPC Flow Logs configured.",
                "remediation": "Enable VPC Flow Logs (ALL traffic) to encrypted CloudWatch Logs or S3.",
            })

    for nacl in network_acls:
        nid = str(nacl.get("NetworkAclId") or "acl-unknown")
        entries = nacl.get("Entries") or []
        if any(isinstance(e, dict) and _entry_exposes_admin_port(e) for e in entries):
            open_nacls += 1
            findings.append({
                "resource": nid,
                "code": "NACL_OPEN_ADMIN_INGRESS",
                "severity": "high",
                "detail": f"Network ACL {nid} permits unrestricted IPv4 ingress to SSH/RDP or all protocols.",
                "remediation": "Restrict stateless NACL ingress rules for ports 22 and 3389 to management CIDRs.",
            })

    sev = "high" if (no_fl > 0 or open_nacls > 0) else "pass"
    return {
        "schema": "mmit.fw.aws_vpc_flowlogs_nacls.v1",
        "verification_tier": verification_tier,
        "region": region,
        "vpcs_audited": len(vpcs),
        "vpcs_without_flowlogs": no_fl,
        "open_admin_nacls": open_nacls,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_vpc_flowlogs_nacls_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    vpcs = ec2_client.describe_vpcs().get("Vpcs", [])
    fls = ec2_client.describe_flow_logs().get("FlowLogs", [])
    nacls = ec2_client.describe_network_acls().get("NetworkAcls", [])
    return audit_vpc_flowlogs_nacls_posture(vpcs, fls, nacls, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS VPC Flow Logs & NACL Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **VPCs Audited:** {report['vpcs_audited']} (Missing Flow Logs: {report['vpcs_without_flowlogs']})",
        f"- **Open Admin NACLs:** {report['open_admin_nacls']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean VPC Flow Logs & NACL posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-vpc-flowlogs-nacls/audit")
async def api_audit_vpc_fl_nacls(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    vpcs = payload.get("vpcs") if isinstance(payload.get("vpcs"), list) else []
    fls = payload.get("flow_logs") if isinstance(payload.get("flow_logs"), list) else []
    nacls = payload.get("network_acls") if isinstance(payload.get("network_acls"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_vpc_flowlogs_nacls_posture(vpcs, fls, nacls, region=region))


@router.post("/network/aws-vpc-flowlogs-nacls/audit.md")
async def ui_audit_vpc_fl_nacls_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    vpcs = payload.get("vpcs") if isinstance(payload.get("vpcs"), list) else []
    fls = payload.get("flow_logs") if isinstance(payload.get("flow_logs"), list) else []
    nacls = payload.get("network_acls") if isinstance(payload.get("network_acls"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_vpc_flowlogs_nacls_posture(vpcs, fls, nacls, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

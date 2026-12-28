"""FWV252D: AWS EC2 Unassociated Elastic IP (EIP) Dangling-DNS & FinOps Auditor (sandbox-verified).

Audits AWS EC2 Elastic IP allocations (``eipalloc-*``) for unassociated / idle
public IPv4 addresses (dangling DNS takeover risk + hourly AWS IPv4 charge).
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("eips_audited", "Total Elastic IP allocations inspected", "int"),
    ("unassociated_eips", "Elastic IPs not associated with any ENI or instance", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_unassociated_eip_posture(
    addresses: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    unassociated = 0

    for addr in addresses:
        aid = str(addr.get("AllocationId") or addr.get("PublicIp") or "eip-unknown")
        if not addr.get("AssociationId") and not addr.get("NetworkInterfaceId") and not addr.get("InstanceId"):
            unassociated += 1
            findings.append({
                "resource": aid,
                "code": "EIP_UNASSOCIATED_ORPHAN",
                "severity": "medium",
                "detail": f"Elastic IP {aid} ({addr.get('PublicIp', 'unknown')}) is unassociated (idle IPv4 cost and dangling DNS risk).",
                "remediation": "Verify no DNS A records point to this EIP, then release unused Elastic IP allocations.",
            })

    sev = "medium" if unassociated > 0 else "pass"
    return {
        "schema": "mmit.fw.aws_ec2_unassociated_eip.v1",
        "verification_tier": verification_tier,
        "region": region,
        "eips_audited": len(addresses),
        "unassociated_eips": unassociated,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_eips_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    addrs = ec2_client.describe_addresses().get("Addresses", [])
    return audit_unassociated_eip_posture(addrs, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Unassociated Elastic IP Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **EIPs Audited:** {report['eips_audited']} | **Unassociated:** {report['unassociated_eips']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (all Elastic IPs are actively associated).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-unassociated-eip/audit")
async def api_audit_unassociated_eip(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    addrs = payload.get("addresses") if isinstance(payload.get("addresses"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_unassociated_eip_posture(addrs, region=region))


@router.post("/network/aws-ec2-unassociated-eip/audit.md")
async def ui_audit_unassociated_eip_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    addrs = payload.get("addresses") if isinstance(payload.get("addresses"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_unassociated_eip_posture(addrs, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""FWV252C: AWS EC2 ENI Source/Destination Check Anti-Spoofing Auditor (sandbox-verified).

Audits AWS EC2 Elastic Network Interfaces (``eni-*``) for ``SourceDestCheck=False``
on non-firewall workloads, which disables AWS hypervisor anti-spoofing and enables
unauthorized IP forwarding/NAT bypass.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("enis_audited", "Total Elastic Network Interfaces inspected", "int"),
    ("srcdest_disabled_enis", "ENIs with SourceDestCheck disabled (anti-spoofing off)", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_eni_srcdest_posture(
    enis: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    disabled = 0

    for eni in enis:
        eid = str(eni.get("NetworkInterfaceId") or "eni-unknown")
        if eni.get("SourceDestCheck") is False:
            disabled += 1
            findings.append({
                "resource": eid,
                "code": "ENI_SOURCE_DEST_CHECK_DISABLED",
                "severity": "high",
                "detail": f"Elastic Network Interface {eid} has SourceDestCheck=False (IP anti-spoofing disabled).",
                "remediation": "Re-enable SourceDestCheck=True unless this ENI belongs to an approved firewall/NAT appliance.",
            })

    sev = "high" if disabled > 0 else "pass"
    return {
        "schema": "mmit.fw.aws_ec2_eni_srcdest_check.v1",
        "verification_tier": verification_tier,
        "region": region,
        "enis_audited": len(enis),
        "srcdest_disabled_enis": disabled,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_enis_from_boto3(ec2_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    enis = ec2_client.describe_network_interfaces().get("NetworkInterfaces", [])
    return audit_eni_srcdest_posture(enis, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 ENI Source/Dest Check Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **ENIs Audited:** {report['enis_audited']} | **SourceDestCheck Disabled:** {report['srcdest_disabled_enis']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (SourceDestCheck anti-spoofing enabled on all inspected ENIs).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-eni-srcdest-check/audit")
async def api_audit_eni_srcdest(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    enis = payload.get("network_interfaces") if isinstance(payload.get("network_interfaces"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_eni_srcdest_posture(enis, region=region))


@router.post("/network/aws-ec2-eni-srcdest-check/audit.md")
async def ui_audit_eni_srcdest_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    enis = payload.get("network_interfaces") if isinstance(payload.get("network_interfaces"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_eni_srcdest_posture(enis, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

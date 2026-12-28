"""FWV247B: AWS RAM Resource Share External-Principal Auditor (sandbox-verified).

Audits AWS Resource Access Manager (RAM) shares for ``allowExternalPrincipals=True``
which permits sharing VPC subnets, Transit Gateways, and Route 53 Resolver rules
outside the AWS Organization boundary.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("shares_audited", "Total RAM resource shares inspected", "int"),
    ("external_principal_shares", "Active RAM shares allowing external principals", "int"),
    ("severity", "Computed risk severity", "text"),
    ("findings_count", "Total findings detected", "int"),
]


def audit_ram_shares_posture(
    shares: list[dict[str, Any]],
    region: str = "us-east-1",
    verification_tier: str = "sandbox",
) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    ext_shares = 0

    for sh in shares:
        sname = str(sh.get("name") or "unnamed-share")
        status = str(sh.get("status") or "ACTIVE").upper()
        if status == "ACTIVE" and bool(sh.get("allowExternalPrincipals")):
            ext_shares += 1
            findings.append({
                "resource": sname,
                "code": "RAM_EXTERNAL_PRINCIPALS_ALLOWED",
                "severity": "high",
                "detail": f"Active RAM resource share {sname} permits sharing with accounts outside the AWS Organization.",
                "remediation": "Set allowExternalPrincipals=False unless cross-organization sharing is explicitly approved.",
            })

    sev = "high" if ext_shares > 0 else "pass"
    return {
        "schema": "mmit.fw.aws_ram_external_share.v1",
        "verification_tier": verification_tier,
        "region": region,
        "shares_audited": len(shares),
        "external_principal_shares": ext_shares,
        "severity": sev,
        "findings_count": len(findings),
        "findings": findings,
    }


def collect_ram_from_boto3(ram_client: Any, region: str = "us-east-1") -> dict[str, Any]:
    shares = ram_client.get_resource_shares(resourceOwner="SELF").get("resourceShares", [])
    return audit_ram_shares_posture(shares, region=region, verification_tier="sandbox")


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# AWS RAM External-Share Perimeter Audit ({report['region']})",
        "",
        f"- **Verification Tier:** {report['verification_tier']}",
        f"- **Severity:** {report['severity']}",
        f"- **Shares Audited:** {report['shares_audited']} | **External Principal Shares:** {report['external_principal_shares']}",
        "",
        "## Findings",
    ]
    if not report["findings"]:
        lines.append("- None (clean AWS RAM share posture).")
    else:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['code']}** ({f['resource']}): {f['detail']}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ram-external-share/audit")
async def api_audit_ram_shares(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    shares = payload.get("shares") if isinstance(payload.get("shares"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return JSONResponse(audit_ram_shares_posture(shares, region=region))


@router.post("/network/aws-ram-external-share/audit.md")
async def ui_audit_ram_shares_md(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    shares = payload.get("shares") if isinstance(payload.get("shares"), list) else []
    region = str(payload.get("region") or "us-east-1")
    return PlainTextResponse(render_markdown(audit_ram_shares_posture(shares, region=region)), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

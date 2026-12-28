"""FWV253B: Moto Sandbox AWS EC2 Customer Gateway BGP ASN & Certificate Auth Auditor."""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS = [
    ("region", "AWS region audited", "text"),
    ("total_cgws", "Total EC2 Customer Gateways inspected", "int"),
    ("psk_only_cgws", "Customer Gateways lacking ACM PCA CertificateArn (PSK-only)", "int"),
    ("non_private_asn_cgws", "Customer Gateways using non-RFC-6996 public BGP ASNs", "int"),
    ("inactive_cgws", "Customer Gateways not in available state", "int"),
    ("posture_score", "Customer Gateway BGP & auth posture score (0-100)", "int"),
    ("severity", "Highest finding severity", "text"),
    ("findings", "Actionable Customer Gateway findings", "list"),
    ("verification_tier", "Verification tier label (sandbox)", "text"),
]


def _is_private_asn(asn_val: int) -> bool:
    return (64512 <= asn_val <= 65534) or (4200000000 <= asn_val <= 4294967294)


def audit_aws_ec2_cgw_bgp_auth(
    ec2_client: Any = None,
    region: str = "us-east-1",
    sample_cgws: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if sample_cgws is not None:
        cgws = sample_cgws
    else:
        if ec2_client is None:
            import boto3

            ec2_client = boto3.client("ec2", region_name=region)
        cgws = ec2_client.describe_customer_gateways().get("CustomerGateways", [])

    psk_only = 0
    non_priv_asn = 0
    inactive = 0
    findings: list[str] = []

    for cgw in cgws:
        cid = cgw.get("CustomerGatewayId", "unknown")
        state = str(cgw.get("State", "")).lower()
        cert_arn = str(cgw.get("CertificateArn", "")).strip()
        try:
            asn = int(cgw.get("BgpAsn", 0))
        except (TypeError, ValueError):
            asn = 0

        if state != "available":
            inactive += 1
            findings.append(f"Customer Gateway {cid} is in state '{state}' (expected available).")
        if not cert_arn:
            psk_only += 1
            findings.append(f"Customer Gateway {cid} lacks CertificateArn (static PSK-only VPN authentication; prefer ACM PCA cert auth).")
        if asn and not _is_private_asn(asn):
            non_priv_asn += 1
            findings.append(f"Customer Gateway {cid} uses non-private BGP ASN {asn}; verify public ASN ownership or use RFC 6996 private ASN.")

    score = max(0, 100 - (psk_only * 20) - (non_priv_asn * 15) - (inactive * 10))
    severity = "HIGH" if (psk_only > 0 and non_priv_asn > 0) else ("MEDIUM" if (psk_only > 0 or non_priv_asn > 0 or inactive > 0) else "PASS")
    return {
        "region": region,
        "total_cgws": len(cgws),
        "psk_only_cgws": psk_only,
        "non_private_asn_cgws": non_priv_asn,
        "inactive_cgws": inactive,
        "posture_score": score,
        "severity": severity,
        "findings": findings,
        "verification_tier": "sandbox (Simulated / automated tests)",
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# AWS EC2 Customer Gateway BGP & Certificate Auth Audit (`{res['region']}`)",
        f"- **Verification Tier:** {res['verification_tier']}",
        f"- **Score:** {res['posture_score']}/100 ({res['severity']})",
        f"- **Total CGWs:** `{res['total_cgws']}` | **PSK-Only:** `{res['psk_only_cgws']}` | **Non-Private ASN:** `{res['non_private_asn_cgws']}`",
        "",
        "## Findings",
    ]
    for f in res["findings"] or ["All Customer Gateways use ACM PCA certificate auth and RFC 6996 private BGP ASNs."]:
        lines.append(f"- {f}")
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/aws-ec2-cgw-bgp-auth-sim/audit")
async def api_audit_cgw(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    res = audit_aws_ec2_cgw_bgp_auth(
        region=str(payload.get("region", "us-east-1")),
        sample_cgws=payload.get("sample_cgws") if isinstance(payload.get("sample_cgws"), list) else [],
    )
    return JSONResponse(res)


@router.get("/network/aws-ec2-cgw-bgp-auth-sim/audit.md")
async def ui_audit_cgw_md(request: Request, region: str = "us-east-1"):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    return PlainTextResponse(render_markdown(audit_aws_ec2_cgw_bgp_auth(region=region, sample_cgws=[])), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

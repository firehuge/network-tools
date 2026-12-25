"""Cloud Egress NAT Gateway, PrivateLink/Private Endpoint & Storage VPC Endpoint Auditor.

Audits AWS, Azure, and GCP VPCs/VNets for direct IGW public-IP egress from
private tiers, PrivateLink/Private Endpoint adoption for storage/KMS/KeyVault,
egress FQDN/Network Firewall inspection, and VPC Flow Logs against CIS Cloud
Benchmarks and CISA SCuBA.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS_CLOUD_EGRESS = [
    ("vpc_id", "Cloud VPC or VNet identifier", "text"),
    ("cloud", "Cloud provider (AWS/Azure/GCP)", "enum"),
    ("private_subnets_direct_igw", "Private subnets have direct IGW public-IP egress", "bool"),
    ("privatelink_storage_kms", "PrivateLink/Private Endpoints used for storage & KMS/KeyVault", "bool"),
    ("egress_fqdn_firewall", "Outbound NAT egress inspected by Network Firewall/FQDN filter", "bool"),
    ("vpc_flow_logs_enabled", "VPC/VNet Flow Logs enabled with >=90d retention", "bool"),
    ("score", "Cloud egress & PrivateLink score (0-100)", "int"),
    ("status", "Compliance status (PASS/WARN/FAIL)", "enum"),
    ("findings", "Identified cloud egress gaps", "list"),
]

_SAMPLE_VPCS: list[dict[str, Any]] = [
    {
        "vpc_id": "vpc-prod-gov-east-01",
        "cloud": "AWS",
        "private_subnets_direct_igw": False,
        "privatelink_storage_kms": True,
        "egress_fqdn_firewall": True,
        "vpc_flow_logs_enabled": True,
    },
    {
        "vpc_id": "vnet-app-west-02",
        "cloud": "Azure",
        "private_subnets_direct_igw": False,
        "privatelink_storage_kms": False,
        "egress_fqdn_firewall": False,
        "vpc_flow_logs_enabled": True,
    },
    {
        "vpc_id": "vpc-sandbox-legacy-03",
        "cloud": "AWS",
        "private_subnets_direct_igw": True,
        "privatelink_storage_kms": False,
        "egress_fqdn_firewall": False,
        "vpc_flow_logs_enabled": False,
    },
]


def audit_cloud_egress(vpcs: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    items = vpcs if isinstance(vpcs, list) and vpcs else _SAMPLE_VPCS
    rows: list[dict[str, Any]] = []
    fail_count = 0
    total_score = 0

    for idx, vpc in enumerate(items):
        vid = str(vpc.get("vpc_id") or f"vpc-{idx + 1}")
        cloud = str(vpc.get("cloud") or "AWS")
        direct_igw = bool(vpc.get("private_subnets_direct_igw", False))
        plink = bool(vpc.get("privatelink_storage_kms", False))
        fqdn_fw = bool(vpc.get("egress_fqdn_firewall", False))
        flow_logs = bool(vpc.get("vpc_flow_logs_enabled", False))

        score = 100
        findings: list[str] = []

        if direct_igw:
            score -= 35
            findings.append("Private workload subnets route directly to IGW with public IPs")
        if not plink:
            score -= 25
            findings.append("Storage/KMS/KeyVault traffic traverses public internet instead of PrivateLink/Private Endpoint")
        if not fqdn_fw:
            score -= 20
            findings.append("NAT Gateway egress lacks centralized Network Firewall / FQDN allow-list inspection")
        if not flow_logs:
            score -= 20
            findings.append("VPC/VNet Flow Logs disabled (CIS Cloud Benchmark / OMB M-21-31 gap)")

        score = max(0, min(100, score))
        status = "PASS" if score >= 85 else ("WARN" if score >= 60 else "FAIL")
        if status == "FAIL":
            fail_count += 1
        total_score += score

        rows.append(
            {
                "vpc_id": vid,
                "cloud": cloud,
                "private_subnets_direct_igw": direct_igw,
                "privatelink_storage_kms": plink,
                "egress_fqdn_firewall": fqdn_fw,
                "vpc_flow_logs_enabled": flow_logs,
                "score": score,
                "status": status,
                "findings": findings,
            }
        )

    avg_score = round(total_score / len(rows), 1) if rows else 0.0
    return {
        "audited_at": datetime.now(timezone.utc).isoformat(),
        "framework": "CIS Cloud Benchmarks / CISA SCuBA",
        "vpcs_audited": len(rows),
        "critical_fail_count": fail_count,
        "overall_score": avg_score,
        "overall_status": "PASS" if avg_score >= 85 and fail_count == 0 else ("WARN" if avg_score >= 60 else "FAIL"),
        "rows": rows,
    }


def render_cloud_egress_md(report: dict[str, Any]) -> str:
    lines = [
        "# Cloud Egress NAT, PrivateLink & VPC Endpoint Audit",
        f"- **Framework:** {report['framework']}",
        f"- **Overall Score:** {report['overall_score']} / 100 ({report['overall_status']})",
        "",
        "| VPC/VNet | Cloud | Direct IGW | PrivateLink | Egress FQDN FW | Flow Logs | Score | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| {r['vpc_id']} | {r['cloud']} | {r['private_subnets_direct_igw']} | "
            f"{r['privatelink_storage_kms']} | {r['egress_fqdn_firewall']} | "
            f"{r['vpc_flow_logs_enabled']} | {r['score']} | {r['status']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-egress-nat-privatelink/audit")
async def api_audit_cloud_egress(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return JSONResponse(audit_cloud_egress(body.get("vpcs")))


@router.post("/network/cloud-egress-nat-privatelink/audit.md")
async def ui_audit_cloud_egress_md(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    body: dict[str, Any] = {}
    try:
        body = await request.json()
    except Exception:
        body = {}
    return PlainTextResponse(render_cloud_egress_md(audit_cloud_egress(body.get("vpcs"))), media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

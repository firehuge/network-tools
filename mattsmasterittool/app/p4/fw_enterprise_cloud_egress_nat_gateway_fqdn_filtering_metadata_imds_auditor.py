"""Enterprise Cloud Egress Firewall FQDN Filtering & IMDSv2 Guard Auditor.

Evaluates multi-cloud VPC/VNet egress hubs (AWS Network Firewall, Azure
Firewall, GCP Cloud NGFW) for centralized FQDN allowlist filtering, IMDSv2
hop-limit enforcement blocking SSRF credential theft, zero public IPs on
backend compute/DBs, org-scoped VPC Endpoint/PrivateLink policies, and SIEM.
Aligned with CIS Cloud Foundations Benchmarks & NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_CLOUD_EGRESS = [
    ("cloud_egress_vpc", "Enterprise cloud egress hub VPC, VNet or Transit Gateway", "text"),
    ("cloud_fw_stack", "Cloud Egress Stack (AWS Network Firewall, Azure Firewall Premium, GCP NGFW)", "text"),
    ("central_fqdn_egress_allowlist", "All workload outbound internet flows traverse central egress FW with FQDN allowlists", "bool"),
    ("imdsv2_metadata_ssrf_blocked", "Compute workloads enforce IMDSv2 (hop-limit 1) / metadata header guards against SSRF", "bool"),
    ("zero_public_ips_backend_tiers", "Zero public IPs attached directly to backend compute, K8s nodes or RDS/SQL databases", "bool"),
    ("privatelink_org_scoped_policy", "VPC Endpoints / PrivateLink enforce org-ID resource policies blocking exfil to external accounts", "bool"),
    ("cloud_egress_denies_siem", "Cloud egress firewall FQDN denies and metadata-access anomalies stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified cloud egress FQDN filtering & IMDSv2 guard findings", "text"),
]

_DEMO_CLOUD_EG = [
    {
        "cloud_egress_vpc": "aws-prod-tgw-egress-anfw-hub",
        "cloud_fw_stack": "AWS Network Firewall + TGW Egress Hub (FQDN Allowlist + IMDSv2 + Org Endpoints)",
        "central_fqdn_egress_allowlist": True,
        "imdsv2_metadata_ssrf_blocked": True,
        "zero_public_ips_backend_tiers": True,
        "privatelink_org_scoped_policy": True,
        "cloud_egress_denies_siem": True,
    },
    {
        "cloud_egress_vpc": "azure-devprod-open-nat-imdsv1",
        "cloud_fw_stack": "Unfiltered NAT Gateway (Open 0.0.0.0/0 Egress / Public DB IPs / IMDSv1 Enabled)",
        "central_fqdn_egress_allowlist": False,
        "imdsv2_metadata_ssrf_blocked": False,
        "zero_public_ips_backend_tiers": False,
        "privatelink_org_scoped_policy": False,
        "cloud_egress_denies_siem": False,
    },
]


def _grade(score: int) -> str:
    if score <= 10:
        return "A"
    if score <= 25:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


def audit_cloud_egress_fqdn_imds(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CLOUD_EG
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("zero_public_ips_backend_tiers", False):
            risk += 30
            notes.append("Backend compute or database instances have direct public IPs bypassing edge controls")
        if not item.get("central_fqdn_egress_allowlist", False):
            risk += 25
            notes.append("Unfiltered cloud NAT egress allows compromised pods/VMs to call arbitrary C2/exfil hosts")
        if not item.get("imdsv2_metadata_ssrf_blocked", False):
            risk += 20
            notes.append("IMDSv1 / unprotected metadata service allows SSRF bugs to steal IAM role credentials")
        if not item.get("privatelink_org_scoped_policy", False):
            risk += 15
            notes.append("Unscoped S3/storage VPC endpoints allow data exfiltration to attacker-owned cloud buckets")
        if not item.get("cloud_egress_denies_siem", False):
            risk += 10
            notes.append("Cloud egress firewall denies not forwarded to central SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cloud_egress_vpc": str(item.get("cloud_egress_vpc", "unknown")),
            "cloud_fw_stack": str(item.get("cloud_fw_stack", "unknown")),
            "central_fqdn_egress_allowlist": bool(item.get("central_fqdn_egress_allowlist", False)),
            "imdsv2_metadata_ssrf_blocked": bool(item.get("imdsv2_metadata_ssrf_blocked", False)),
            "zero_public_ips_backend_tiers": bool(item.get("zero_public_ips_backend_tiers", False)),
            "privatelink_org_scoped_policy": bool(item.get("privatelink_org_scoped_policy", False)),
            "cloud_egress_denies_siem": bool(item.get("cloud_egress_denies_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_cloud_egress_nat_gateway_fqdn_filtering_metadata_imds_auditor",
        "standards": ["CIS AWS/Azure/GCP Foundations", "NIST SP 800-53 SC-7"],
        "total_vpcs": len(results),
        "critical_vpcs": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Cloud Egress Firewall FQDN Filtering & IMDSv2 Guard Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Cloud Egress Hubs Audited:** {report['total_vpcs']} ({report['critical_vpcs']} critical)",
        "",
        "| Egress VPC/VNet | Stack | FQDN Allow | IMDSv2 | No Pub Backend | Org Endpoints | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cloud_egress_vpc']} | {r['cloud_fw_stack']} | "
            f"{'Yes' if r['central_fqdn_egress_allowlist'] else 'No'} | "
            f"{'Yes' if r['imdsv2_metadata_ssrf_blocked'] else 'No'} | "
            f"{'Yes' if r['zero_public_ips_backend_tiers'] else 'No'} | "
            f"{'Yes' if r['privatelink_org_scoped_policy'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-egress-fqdn-imds-guard/audit")
async def api_audit_cloud_egress(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_egress_fqdn_imds(body.get("items"))


@router.post("/network/cloud-egress-fqdn-imds-guard.md", response_class=PlainTextResponse)
async def md_audit_cloud_egress(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_egress_fqdn_imds(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

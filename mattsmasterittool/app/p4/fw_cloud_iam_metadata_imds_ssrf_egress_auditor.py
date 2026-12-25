"""Cloud Metadata (IMDSv2 / GCP / Azure) & SSRF Egress Guard Auditor.

Evaluates cloud compute and Kubernetes workloads for IMDSv2 hop-limit=1
enforcement, pod network-policy blocking of link-local metadata endpoints,
WAF SSRF inspection, egress proxy internal-redirect blocking, and VPC-endpoint
IAM condition keys.
Aligned with NIST SP 800-53 SC-7, CIS Cloud Benchmarks, and OWASP SSRF.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_IMDS_SSRF = [
    ("cloud_workload", "Cloud account, VPC, or Kubernetes cluster name", "text"),
    ("cloud_provider", "Cloud provider (AWS, Azure, GCP)", "text"),
    ("imdsv2_hop_limit_one", "IMDSv2 (or cloud-native token metadata) with hop-limit=1 enforced", "bool"),
    ("pod_metadata_netpol_block", "Container/pod network policy blocks link-local metadata IP", "bool"),
    ("waf_ssrf_rules_active", "Ingress WAF enforces SSRF payload and metadata header rules", "bool"),
    ("egress_proxy_blocks_rfc1918", "Outbound HTTP proxy blocks redirects to private/link-local IPs", "bool"),
    ("vpc_endpoint_iam_bound", "IAM role sessions bound to VPC-endpoint source condition keys", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified IMDS and SSRF egress findings", "text"),
]

_DEMO_IMDS = [
    {
        "cloud_workload": "aws-prod-eks-web-tier",
        "cloud_provider": "AWS",
        "imdsv2_hop_limit_one": True,
        "pod_metadata_netpol_block": True,
        "waf_ssrf_rules_active": True,
        "egress_proxy_blocks_rfc1918": True,
        "vpc_endpoint_iam_bound": True,
    },
    {
        "cloud_workload": "aws-legacy-ec2-imdsv1-app",
        "cloud_provider": "AWS",
        "imdsv2_hop_limit_one": False,
        "pod_metadata_netpol_block": False,
        "waf_ssrf_rules_active": False,
        "egress_proxy_blocks_rfc1918": False,
        "vpc_endpoint_iam_bound": False,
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


def audit_cloud_imds_ssrf_guard(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_IMDS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("imdsv2_hop_limit_one", False):
            risk += 30
            notes.append("IMDSv1 enabled or hop-limit > 1 (SSRF credential-theft risk)")
        if not item.get("pod_metadata_netpol_block", False):
            risk += 25
            notes.append("Untrusted pods can reach node link-local metadata endpoint")
        if not item.get("waf_ssrf_rules_active", False):
            risk += 15
            notes.append("Ingress WAF missing SSRF payload and metadata-header inspection")
        if not item.get("egress_proxy_blocks_rfc1918", False):
            risk += 15
            notes.append("Outbound proxy permits HTTP redirects to private/link-local ranges")
        if not item.get("vpc_endpoint_iam_bound", False):
            risk += 15
            notes.append("Cloud IAM roles lack VPC-endpoint source condition binding")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cloud_workload": str(item.get("cloud_workload", "unknown")),
            "cloud_provider": str(item.get("cloud_provider", "unknown")),
            "imdsv2_hop_limit_one": bool(item.get("imdsv2_hop_limit_one", False)),
            "pod_metadata_netpol_block": bool(item.get("pod_metadata_netpol_block", False)),
            "waf_ssrf_rules_active": bool(item.get("waf_ssrf_rules_active", False)),
            "egress_proxy_blocks_rfc1918": bool(item.get("egress_proxy_blocks_rfc1918", False)),
            "vpc_endpoint_iam_bound": bool(item.get("vpc_endpoint_iam_bound", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cloud_iam_metadata_imds_ssrf_egress_auditor",
        "standards": ["NIST SP 800-53 SC-7", "CIS Cloud Benchmarks", "OWASP SSRF"],
        "total_workloads": len(results),
        "critical_workloads": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Cloud Metadata (IMDSv2) & SSRF Egress Guard Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Workloads Audited:** {report['total_workloads']} ({report['critical_workloads']} critical)",
        "",
        "| Workload | Cloud | IMDSv2 Hop=1 | Pod Block | WAF SSRF | Egress Block | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cloud_workload']} | {r['cloud_provider']} | "
            f"{'Yes' if r['imdsv2_hop_limit_one'] else 'No'} | "
            f"{'Yes' if r['pod_metadata_netpol_block'] else 'No'} | "
            f"{'Yes' if r['waf_ssrf_rules_active'] else 'No'} | "
            f"{'Yes' if r['egress_proxy_blocks_rfc1918'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/cloud-imds-ssrf-egress-guard/audit")
async def api_audit_imds_ssrf(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_cloud_imds_ssrf_guard(body.get("items"))


@router.post("/network/cloud-imds-ssrf-egress-guard.md", response_class=PlainTextResponse)
async def md_audit_imds_ssrf(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_cloud_imds_ssrf_guard(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""Kubernetes Egress FQDN, NodePort Exposure & Cloud Metadata (IMDSv2) Guard Auditor.

Evaluates EKS/AKS/GKE/OpenShift clusters for default-deny pod egress, L7 FQDN
allowlists, cloud link-local metadata (IMDSv2) isolation, NodePort exposure, and
dedicated egress NAT gateway attribution.
Aligned with CIS Kubernetes Benchmark, NSA-CISA K8s Hardening Guide, and NIST SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_K8S_EGRESS = [
    ("cluster", "Kubernetes cluster name", "text"),
    ("cni_engine", "CNI dataplane (Cilium, Calico, etc.)", "text"),
    ("default_deny_egress_pct", "Percent of workload namespaces with default-deny egress", "int"),
    ("fqdn_allowlist_enforced", "L7 FQDN egress allowlist enforced", "bool"),
    ("imds_metadata_blocked", "Cloud link-local metadata endpoint blocked from workload pods", "bool"),
    ("exposed_nodeports", "Count of unauthenticated NodePort services exposed", "int"),
    ("egress_nat_attribution", "Dedicated egress gateway NAT IP attribution enabled", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Kubernetes egress findings", "text"),
]

_DEMO_CLUSTERS = [
    {
        "cluster": "prod-eks-payments-us-east",
        "cni_engine": "Cilium eBPF",
        "default_deny_egress_pct": 100,
        "fqdn_allowlist_enforced": True,
        "imds_metadata_blocked": True,
        "exposed_nodeports": 0,
        "egress_nat_attribution": True,
    },
    {
        "cluster": "staging-aks-analytics-west",
        "cni_engine": "Azure CNI",
        "default_deny_egress_pct": 35,
        "fqdn_allowlist_enforced": False,
        "imds_metadata_blocked": False,
        "exposed_nodeports": 4,
        "egress_nat_attribution": False,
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


def audit_k8s_egress_fqdn(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CLUSTERS
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        pct = int(item.get("default_deny_egress_pct", 0))
        if pct < 90:
            risk += 25
            notes.append(f"Default-deny egress at {pct}% (<90% target)")
        if not item.get("fqdn_allowlist_enforced", False):
            risk += 20
            notes.append("No L7 FQDN egress allowlist enforced")
        if not item.get("imds_metadata_blocked", False):
            risk += 30
            notes.append("Cloud metadata endpoint reachable from workload pods (IMDSv2 risk)")
        nports = int(item.get("exposed_nodeports", 0))
        if nports > 0:
            risk += 15
            notes.append(f"{nports} exposed NodePort services bypass ingress WAF")
        if not item.get("egress_nat_attribution", False):
            risk += 10
            notes.append("Missing dedicated egress gateway IP attribution")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cluster": str(item.get("cluster", "unknown")),
            "cni_engine": str(item.get("cni_engine", "unknown")),
            "default_deny_egress_pct": pct,
            "fqdn_allowlist_enforced": bool(item.get("fqdn_allowlist_enforced", False)),
            "imds_metadata_blocked": bool(item.get("imds_metadata_blocked", False)),
            "exposed_nodeports": nports,
            "egress_nat_attribution": bool(item.get("egress_nat_attribution", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cloud_k8s_egress_fqdn_cilium_auditor",
        "standards": ["CIS Kubernetes Benchmark", "NSA-CISA K8s Hardening", "NIST SC-7"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Kubernetes Egress FQDN & IMDSv2 Guard Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Cluster | CNI | Default-Deny % | FQDN Lock | IMDS Blocked | NodePorts | Grade | Findings |",
        "| --- | --- | ---: | :---: | :---: | ---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cluster']} | {r['cni_engine']} | {r['default_deny_egress_pct']}% | "
            f"{'Yes' if r['fqdn_allowlist_enforced'] else 'No'} | "
            f"{'Yes' if r['imds_metadata_blocked'] else 'No'} | {r['exposed_nodeports']} | "
            f"{r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/k8s-egress-fqdn-cilium-policy/audit")
async def api_audit_k8s_egress(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_k8s_egress_fqdn(body.get("items"))


@router.post("/network/k8s-egress-fqdn-cilium-policy.md", response_class=PlainTextResponse)
async def md_audit_k8s_egress(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_k8s_egress_fqdn(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

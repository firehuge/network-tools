"""Enterprise Kubernetes CNI NetworkPolicy Default-Deny & Pod-Egress Firewall Auditor.

Evaluates Kubernetes clusters (Cilium eBPF, Calico Enterprise, EKS/AKS/GKE
Dataplane V2) for namespace default-deny ingress+egress policies, cloud-metadata
IMDS pod-egress blocking, DNS/FQDN egress allowlists, admission guardrails
blocking hostNetwork pods, and Hubble/Calico flow-drop SIEM telemetry.
Aligned with NSA/CISA Kubernetes Hardening Guide and CIS Kubernetes Benchmark.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_K8S_CNI = [
    ("k8s_cluster", "Kubernetes cluster & production namespace scope", "text"),
    ("cni_plugin", "CNI (Cilium eBPF, Calico Enterprise, GKE Dataplane V2, AWS VPC CNI)", "text"),
    ("default_deny_all_ns", "Every production namespace enforces default-deny Ingress and Egress NetworkPolicy", "bool"),
    ("imds_metadata_egress_blocked", "Pod egress to cloud instance metadata service (IMDS) blocked by CNI policy", "bool"),
    ("fqdn_egress_allowlist_enforced", "Pod internet egress restricted to explicit L7 DNS/FQDN allowlists", "bool"),
    ("hostnetwork_blocked_admission", "Pod Security Admission / Kyverno blocks hostNetwork & hostPort bypasses", "bool"),
    ("cni_policy_drops_siem", "Hubble / Calico NetworkPolicy drop events streamed to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Kubernetes CNI NetworkPolicy & pod-egress findings", "text"),
]

_DEMO_CNI = [
    {
        "k8s_cluster": "prod-eks-us-east-cilium-ebpf",
        "cni_plugin": "Cilium eBPF + Hubble + Kyverno Admission",
        "default_deny_all_ns": True,
        "imds_metadata_egress_blocked": True,
        "fqdn_egress_allowlist_enforced": True,
        "hostnetwork_blocked_admission": True,
        "cni_policy_drops_siem": True,
    },
    {
        "k8s_cluster": "dev-flat-pod-network-no-netpol",
        "cni_plugin": "Default Flat CNI (Zero NetworkPolicies)",
        "default_deny_all_ns": False,
        "imds_metadata_egress_blocked": False,
        "fqdn_egress_allowlist_enforced": False,
        "hostnetwork_blocked_admission": False,
        "cni_policy_drops_siem": False,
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


def audit_k8s_cni_networkpolicy(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_CNI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("default_deny_all_ns", False):
            risk += 25
            notes.append("Namespaces lack default-deny Ingress/Egress NetworkPolicy (flat pod lateral movement)")
        if not item.get("imds_metadata_egress_blocked", False):
            risk += 25
            notes.append("Pods can reach cloud node IMDS metadata endpoint to steal IAM node role credentials")
        if not item.get("fqdn_egress_allowlist_enforced", False):
            risk += 20
            notes.append("Unrestricted pod internet egress permits reverse shells and payload downloads")
        if not item.get("hostnetwork_blocked_admission", False):
            risk += 15
            notes.append("Admission policy allows hostNetwork=true pods to bypass CNI NetworkPolicies")
        if not item.get("cni_policy_drops_siem", False):
            risk += 15
            notes.append("CNI NetworkPolicy drop telemetry not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "k8s_cluster": str(item.get("k8s_cluster", "unknown")),
            "cni_plugin": str(item.get("cni_plugin", "unknown")),
            "default_deny_all_ns": bool(item.get("default_deny_all_ns", False)),
            "imds_metadata_egress_blocked": bool(item.get("imds_metadata_egress_blocked", False)),
            "fqdn_egress_allowlist_enforced": bool(item.get("fqdn_egress_allowlist_enforced", False)),
            "hostnetwork_blocked_admission": bool(item.get("hostnetwork_blocked_admission", False)),
            "cni_policy_drops_siem": bool(item.get("cni_policy_drops_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_k8s_cni_networkpolicy_default_deny_egress_auditor",
        "standards": ["NSA/CISA Kubernetes Hardening Guide", "CIS Kubernetes Benchmark"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Kubernetes CNI NetworkPolicy Default-Deny & Pod-Egress Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Cluster | CNI | Default Deny | IMDS Block | FQDN Egress | No hostNet | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['k8s_cluster']} | {r['cni_plugin']} | "
            f"{'Yes' if r['default_deny_all_ns'] else 'No'} | "
            f"{'Yes' if r['imds_metadata_egress_blocked'] else 'No'} | "
            f"{'Yes' if r['fqdn_egress_allowlist_enforced'] else 'No'} | "
            f"{'Yes' if r['hostnetwork_blocked_admission'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/k8s-cni-netpol-default-deny-egress/audit")
async def api_audit_k8s_cni(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_k8s_cni_networkpolicy(body.get("items"))


@router.post("/network/k8s-cni-netpol-default-deny-egress.md", response_class=PlainTextResponse)
async def md_audit_k8s_cni(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_k8s_cni_networkpolicy(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

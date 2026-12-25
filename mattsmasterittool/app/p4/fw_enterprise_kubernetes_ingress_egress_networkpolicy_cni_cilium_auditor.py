"""Enterprise Kubernetes CNI (Cilium / Calico) NetworkPolicy & Ingress Auditor.

Evaluates Kubernetes clusters for namespace default-deny ingress/egress
NetworkPolicies (zero flat pod-to-pod mesh), strict API-server (6443) & etcd
(2379) network isolation, zero hostNetwork/NodePort bypasses in workload
namespaces, WAF + TLS 1.3 on Ingress/Gateway API controllers, and SIEM alerts.
Aligned with CIS Kubernetes Benchmark, NSA/CISA K8s Hardening & NIST SP 800-190.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_K8S_CNI = [
    ("k8s_cluster_name", "Enterprise Kubernetes cluster name (EKS, AKS, GKE, OpenShift, Rancher)", "text"),
    ("cni_network_stack", "CNI & Ingress Stack (Cilium eBPF + Hubble, Calico Enterprise, Envoy Gateway)", "text"),
    ("default_deny_netpol_all_ns", "100% of workload namespaces enforce default-deny ingress & egress NetworkPolicies", "bool"),
    ("apiserver_etcd_cidr_isolated", "Kube-API (6443) and etcd (2379) strictly restricted to control-plane & admin CIDRs", "bool"),
    ("zero_hostnetwork_nodeport_bypass", "Pod Security Admission blocks hostNetwork:true and NodePort exposure in app namespaces", "bool"),
    ("ingress_waf_tls13_enforced", "All Ingress / Gateway API controllers enforce TLS 1.3 and inline WAF inspection", "bool"),
    ("cni_policy_drops_hubble_siem", "Cilium Hubble / Calico L3-L7 policy drops and API-server denies stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Kubernetes CNI NetworkPolicy & Ingress security findings", "text"),
]

_DEMO_K8S_CNI = [
    {
        "k8s_cluster_name": "eks-prod-cilium-ebpf-zero-trust",
        "cni_network_stack": "Cilium eBPF + Hubble + Envoy Gateway (Default-Deny NetPol + Private API 6443)",
        "default_deny_netpol_all_ns": True,
        "apiserver_etcd_cidr_isolated": True,
        "zero_hostnetwork_nodeport_bypass": True,
        "ingress_waf_tls13_enforced": True,
        "cni_policy_drops_hubble_siem": True,
    },
    {
        "k8s_cluster_name": "devprod-k8s-flat-pod-public-api",
        "cni_network_stack": "Flat Pod CNI (No NetworkPolicies / Public 0.0.0.0/0 API 6443 / Open NodePorts)",
        "default_deny_netpol_all_ns": False,
        "apiserver_etcd_cidr_isolated": False,
        "zero_hostnetwork_nodeport_bypass": False,
        "ingress_waf_tls13_enforced": False,
        "cni_policy_drops_hubble_siem": False,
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


def audit_k8s_cni_networkpolicy_ingress(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_K8S_CNI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("apiserver_etcd_cidr_isolated", False):
            risk += 30
            notes.append("Publicly exposed Kube-API (6443) or reachable etcd (2379) risks full cluster takeover")
        if not item.get("default_deny_netpol_all_ns", False):
            risk += 25
            notes.append("Missing default-deny NetworkPolicies allows unrestricted lateral movement across all pods")
        if not item.get("zero_hostnetwork_nodeport_bypass", False):
            risk += 20
            notes.append("hostNetwork:true or raw NodePorts bypass CNI segmentation and Ingress WAF controls")
        if not item.get("ingress_waf_tls13_enforced", False):
            risk += 15
            notes.append("Cluster Ingress lacks TLS 1.3 or inline WAF protection against OWASP L7 exploits")
        if not item.get("cni_policy_drops_hubble_siem", False):
            risk += 10
            notes.append("CNI NetworkPolicy drops (Hubble/Calico) not streamed to central SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "k8s_cluster_name": str(item.get("k8s_cluster_name", "unknown")),
            "cni_network_stack": str(item.get("cni_network_stack", "unknown")),
            "default_deny_netpol_all_ns": bool(item.get("default_deny_netpol_all_ns", False)),
            "apiserver_etcd_cidr_isolated": bool(item.get("apiserver_etcd_cidr_isolated", False)),
            "zero_hostnetwork_nodeport_bypass": bool(item.get("zero_hostnetwork_nodeport_bypass", False)),
            "ingress_waf_tls13_enforced": bool(item.get("ingress_waf_tls13_enforced", False)),
            "cni_policy_drops_hubble_siem": bool(item.get("cni_policy_drops_hubble_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_kubernetes_ingress_egress_networkpolicy_cni_cilium_auditor",
        "standards": ["CIS Kubernetes Benchmark", "NSA/CISA K8s Hardening", "NIST SP 800-190"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Kubernetes CNI (Cilium / Calico) NetworkPolicy & Ingress Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Cluster | CNI Stack | Default-Deny | API/etcd Iso | No HostNet | Ingress WAF | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['k8s_cluster_name']} | {r['cni_network_stack']} | "
            f"{'Yes' if r['default_deny_netpol_all_ns'] else 'No'} | "
            f"{'Yes' if r['apiserver_etcd_cidr_isolated'] else 'No'} | "
            f"{'Yes' if r['zero_hostnetwork_nodeport_bypass'] else 'No'} | "
            f"{'Yes' if r['ingress_waf_tls13_enforced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/k8s-cni-networkpolicy-ingress-sec/audit")
async def api_audit_k8s_cni(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_k8s_cni_networkpolicy_ingress(body.get("items"))


@router.post("/network/k8s-cni-networkpolicy-ingress-sec.md", response_class=PlainTextResponse)
async def md_audit_k8s_cni(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_k8s_cni_networkpolicy_ingress(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

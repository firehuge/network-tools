"""Enterprise Kubernetes eBPF CNI (Cilium / Calico) NetworkPolicy & Egress Auditor.

Evaluates enterprise Kubernetes clusters for namespace default-deny ingress &
egress NetworkPolicy baselines, L7 DNS/FQDN & HTTP-path eBPF enforcement
blocking cloud-metadata-endpoint & C2 egress, WireGuard/IPsec transparent node-
to-node pod encryption, dedicated Egress Gateway static source-IPs integrating
with perimeter firewalls, and Hubble/Calico SIEM dropped-flow alerting.
Aligned with NSA/CISA Kubernetes Hardening Guide & CIS Kubernetes Benchmark.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_K8S_CNI = [
    ("k8s_cluster_cni_domain", "Enterprise Kubernetes eBPF CNI & NetworkPolicy cluster domain", "text"),
    ("cni_enforcement_stack", "CNI Stack (Cilium eBPF + Hubble, Calico Enterprise, EKS/AKS/GKE Dataplane V2)", "text"),
    ("ns_default_deny_ingress_egress", "100% of production namespaces enforce default-deny ingress & egress NetworkPolicies", "bool"),
    ("l7_fqdn_metadata_egress_guard", "L7 DNS/FQDN eBPF policies restrict pod egress & block unauthorized cloud-metadata access", "bool"),
    ("wireguard_ipsec_pod_crypto", "Transparent WireGuard or IPsec node-to-node encryption protects all cross-node pod traffic", "bool"),
    ("egress_gw_static_fw_identity", "Dedicated K8s Egress Gateway maps namespaces to deterministic static IPs on perimeter FWs", "bool"),
    ("hubble_calico_drop_siem", "Hubble / Calico eBPF policy drops & unexpected east-west pod scans stream to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Kubernetes eBPF CNI NetworkPolicy & egress-gateway findings", "text"),
]

_DEMO_K8S_CNI = [
    {
        "k8s_cluster_cni_domain": "prod-eks-cilium-ebpf-hubble-wireguard",
        "cni_enforcement_stack": "Cilium eBPF + Hubble (Default-Deny + L7 FQDN + WireGuard + Static Egress GW)",
        "ns_default_deny_ingress_egress": True,
        "l7_fqdn_metadata_egress_guard": True,
        "wireguard_ipsec_pod_crypto": True,
        "egress_gw_static_fw_identity": True,
        "hubble_calico_drop_siem": True,
    },
    {
        "k8s_cluster_cni_domain": "legacy-flat-k8s-no-netpol-open-egress",
        "cni_enforcement_stack": "Flat Cluster CNI (0 NetworkPolicies / Unencrypted Pod Overlay / Open Metadata & Egress)",
        "ns_default_deny_ingress_egress": False,
        "l7_fqdn_metadata_egress_guard": False,
        "wireguard_ipsec_pod_crypto": False,
        "egress_gw_static_fw_identity": False,
        "hubble_calico_drop_siem": False,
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


def audit_k8s_cilium_calico_ebpf_netpol(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_K8S_CNI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ns_default_deny_ingress_egress", False):
            risk += 30
            notes.append("Flat Kubernetes clusters without default-deny NetworkPolicies let one compromised pod scan every service")
        if not item.get("l7_fqdn_metadata_egress_guard", False):
            risk += 25
            notes.append("Unrestricted pod egress allows SSRF cloud-metadata credential theft and direct C2 callbacks")
        if not item.get("wireguard_ipsec_pod_crypto", False):
            risk += 20
            notes.append("Unencrypted cross-node pod overlay traffic exposes internal microservice tokens on the DC underlay")
        if not item.get("egress_gw_static_fw_identity", False):
            risk += 15
            notes.append("Shared worker-node SNAT prevents corporate perimeter firewalls from distinguishing prod vs dev pod egress")
        if not item.get("hubble_calico_drop_siem", False):
            risk += 10
            notes.append("eBPF CNI policy-drop events and pod port-scans not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "k8s_cluster_cni_domain": str(item.get("k8s_cluster_cni_domain", "unknown")),
            "cni_enforcement_stack": str(item.get("cni_enforcement_stack", "unknown")),
            "ns_default_deny_ingress_egress": bool(item.get("ns_default_deny_ingress_egress", False)),
            "l7_fqdn_metadata_egress_guard": bool(item.get("l7_fqdn_metadata_egress_guard", False)),
            "wireguard_ipsec_pod_crypto": bool(item.get("wireguard_ipsec_pod_crypto", False)),
            "egress_gw_static_fw_identity": bool(item.get("egress_gw_static_fw_identity", False)),
            "hubble_calico_drop_siem": bool(item.get("hubble_calico_drop_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_kubernetes_cilium_calico_ebpf_cni_network_policy_egress_auditor",
        "standards": ["NSA/CISA Kubernetes Hardening Guide", "CIS Kubernetes Benchmark"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Kubernetes eBPF CNI (Cilium / Calico) NetworkPolicy & Egress Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **K8s Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Cluster Domain | Stack | Def-Deny | L7 FQDN | WG/IPsec | Egress GW | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['k8s_cluster_cni_domain']} | {r['cni_enforcement_stack']} | "
            f"{'Yes' if r['ns_default_deny_ingress_egress'] else 'No'} | "
            f"{'Yes' if r['l7_fqdn_metadata_egress_guard'] else 'No'} | "
            f"{'Yes' if r['wireguard_ipsec_pod_crypto'] else 'No'} | "
            f"{'Yes' if r['egress_gw_static_fw_identity'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/k8s-cilium-calico-ebpf-netpol-sec/audit")
async def api_audit_k8s_cni(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_k8s_cilium_calico_ebpf_netpol(body.get("items"))


@router.post("/network/k8s-cilium-calico-ebpf-netpol-sec.md", response_class=PlainTextResponse)
async def md_audit_k8s_cni(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_k8s_cilium_calico_ebpf_netpol(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

"""eBPF Container Runtime Network & L7 Process-Identity Egress Auditor.

Evaluates Kubernetes and container clusters for eBPF L3/L4/L7 identity network
enforcement, kernel socket-layer reverse-shell blocking, denied hostNetwork
admission escapes, DNS-aware FQDN egress per namespace, and SIEM runtime alerts.
Aligned with NIST SP 800-190, CIS Kubernetes Benchmarks, and CISA K8s Hardening.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_EBPF_NET = [
    ("cluster_name", "Kubernetes or container runtime cluster name", "text"),
    ("ebpf_engine", "eBPF engine (Cilium + Tetragon, Falco, Calico eBPF)", "text"),
    ("ebpf_l7_identity_enforced", "eBPF L3/L4/L7 workload-identity policies enforced", "bool"),
    ("reverse_shell_egress_blocked", "Unexpected shell/binary outbound sockets blocked in kernel", "bool"),
    ("hostnetwork_pods_denied", "Admission policy denies hostNetwork and privileged net escapes", "bool"),
    ("namespace_fqdn_egress_locked", "DNS-aware FQDN egress allowlists enforced per namespace", "bool"),
    ("runtime_net_alerts_siem", "eBPF runtime network drop/anomaly events streamed to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified eBPF container network findings", "text"),
]

_DEMO_EBPF = [
    {
        "cluster_name": "prod-eks-cilium-tetragon",
        "ebpf_engine": "Cilium + Tetragon eBPF",
        "ebpf_l7_identity_enforced": True,
        "reverse_shell_egress_blocked": True,
        "hostnetwork_pods_denied": True,
        "namespace_fqdn_egress_locked": True,
        "runtime_net_alerts_siem": True,
    },
    {
        "cluster_name": "dev-k8s-flat-iptables",
        "ebpf_engine": "Default kube-proxy (No eBPF)",
        "ebpf_l7_identity_enforced": False,
        "reverse_shell_egress_blocked": False,
        "hostnetwork_pods_denied": False,
        "namespace_fqdn_egress_locked": False,
        "runtime_net_alerts_siem": False,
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


def audit_ebpf_runtime_network(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_EBPF
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("ebpf_l7_identity_enforced", False):
            risk += 25
            notes.append("No eBPF L3/L4/L7 workload-identity network enforcement")
        if not item.get("reverse_shell_egress_blocked", False):
            risk += 25
            notes.append("Kernel socket-layer reverse-shell egress not blocked")
        if not item.get("hostnetwork_pods_denied", False):
            risk += 20
            notes.append("Pods can request hostNetwork to bypass cluster network policies")
        if not item.get("namespace_fqdn_egress_locked", False):
            risk += 15
            notes.append("Namespaces lack DNS-aware FQDN egress allowlists")
        if not item.get("runtime_net_alerts_siem", False):
            risk += 15
            notes.append("Container runtime network anomalies not streamed to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "cluster_name": str(item.get("cluster_name", "unknown")),
            "ebpf_engine": str(item.get("ebpf_engine", "unknown")),
            "ebpf_l7_identity_enforced": bool(item.get("ebpf_l7_identity_enforced", False)),
            "reverse_shell_egress_blocked": bool(item.get("reverse_shell_egress_blocked", False)),
            "hostnetwork_pods_denied": bool(item.get("hostnetwork_pods_denied", False)),
            "namespace_fqdn_egress_locked": bool(item.get("namespace_fqdn_egress_locked", False)),
            "runtime_net_alerts_siem": bool(item.get("runtime_net_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_container_image_egress_runtime_ebpf_network_auditor",
        "standards": ["NIST SP 800-190", "CIS Kubernetes", "CISA K8s Hardening"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# eBPF Container Runtime Network & L7 Process-Identity Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Cluster | Engine | eBPF L7 | Block RevShell | Deny hostNet | FQDN Egress | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['cluster_name']} | {r['ebpf_engine']} | "
            f"{'Yes' if r['ebpf_l7_identity_enforced'] else 'No'} | "
            f"{'Yes' if r['reverse_shell_egress_blocked'] else 'No'} | "
            f"{'Yes' if r['hostnetwork_pods_denied'] else 'No'} | "
            f"{'Yes' if r['namespace_fqdn_egress_locked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/ebpf-runtime-container-network-guard/audit")
async def api_audit_ebpf_net(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_ebpf_runtime_network(body.get("items"))


@router.post("/network/ebpf-runtime-container-network-guard.md", response_class=PlainTextResponse)
async def md_audit_ebpf_net(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_ebpf_runtime_network(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

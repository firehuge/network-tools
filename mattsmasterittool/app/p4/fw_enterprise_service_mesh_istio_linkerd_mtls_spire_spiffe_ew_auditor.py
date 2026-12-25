"""Enterprise Service Mesh (Istio / Linkerd / Cilium) Strict mTLS & SPIFFE Auditor.

Evaluates cloud-native service meshes for global STRICT mTLS mode (zero
PERMISSIVE plaintext fallback), short-lived SPIFFE/SPIRE workload SVIDs (<24h),
default-deny L7 AuthorizationPolicy restricting microservice verbs/paths,
egress-gateway enforcement blocking unapproved pod internet calls, and SIEM.
Aligned with NIST SP 800-204B Microservices Security & CNCF Mesh Security.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_MESH_MTLS = [
    ("mesh_cluster_name", "Enterprise Kubernetes service mesh cluster or multi-cluster mesh domain", "text"),
    ("mesh_stack", "Service Mesh Stack (Istio Ambient/Sidecar, Linkerd Enterprise, Cilium Mesh + SPIRE)", "text"),
    ("global_strict_mtls_no_permiss", "Global PeerAuthentication enforces STRICT mTLS with zero PERMISSIVE plaintext namespaces", "bool"),
    ("spiffe_spire_svid_short_ttl", "SPIFFE/SPIRE cryptographic workload identities rotate SVID certs every <=24 hours", "bool"),
    ("default_deny_l7_authz_policy", "Default-deny L7 AuthorizationPolicy enforces least-privilege HTTP/gRPC verb & path ACLs", "bool"),
    ("egress_gateway_pod_inet_lock", "All pod outbound internet calls mediated via audited Egress Gateway (zero direct NAT)", "bool"),
    ("mesh_mtls_reject_siem", "Mesh mTLS handshake failures, L7 authz denies and unapproved egress alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified service mesh strict mTLS, SPIFFE & L7 authorization findings", "text"),
]

_DEMO_MESH = [
    {
        "mesh_cluster_name": "prod-eks-istio-strict-spire-egressgw",
        "mesh_stack": "Istio 1.24 + SPIRE (Global STRICT mTLS + 12h SVIDs + Default-Deny L7 + Egress GW)",
        "global_strict_mtls_no_permiss": True,
        "spiffe_spire_svid_short_ttl": True,
        "default_deny_l7_authz_policy": True,
        "egress_gateway_pod_inet_lock": True,
        "mesh_mtls_reject_siem": True,
    },
    {
        "mesh_cluster_name": "legacy-k8s-permissive-mesh-open-egress",
        "mesh_stack": "Istio PERMISSIVE Mode (Plaintext Fallback / No L7 AuthZ / Direct Pod Internet)",
        "global_strict_mtls_no_permiss": False,
        "spiffe_spire_svid_short_ttl": False,
        "default_deny_l7_authz_policy": False,
        "egress_gateway_pod_inet_lock": False,
        "mesh_mtls_reject_siem": False,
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


def audit_service_mesh_istio_spiffe_mtls(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MESH
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("global_strict_mtls_no_permiss", False):
            risk += 30
            notes.append("PERMISSIVE mesh mode lets rogue or unmeshed pods send plaintext east-west microservice traffic")
        if not item.get("default_deny_l7_authz_policy", False):
            risk += 25
            notes.append("Missing default-deny L7 AuthorizationPolicy allows any compromised pod to invoke sensitive internal APIs")
        if not item.get("egress_gateway_pod_inet_lock", False):
            risk += 20
            notes.append("Direct pod-to-internet egress enables stealthy C2 beaconing & data exfiltration bypassing proxy inspection")
        if not item.get("spiffe_spire_svid_short_ttl", False):
            risk += 15
            notes.append("Long-lived or static mesh certificates widen the blast radius of compromised workload credentials")
        if not item.get("mesh_mtls_reject_siem", False):
            risk += 10
            notes.append("Service mesh L7 authorization denies and mTLS anomalies not correlated in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mesh_cluster_name": str(item.get("mesh_cluster_name", "unknown")),
            "mesh_stack": str(item.get("mesh_stack", "unknown")),
            "global_strict_mtls_no_permiss": bool(item.get("global_strict_mtls_no_permiss", False)),
            "spiffe_spire_svid_short_ttl": bool(item.get("spiffe_spire_svid_short_ttl", False)),
            "default_deny_l7_authz_policy": bool(item.get("default_deny_l7_authz_policy", False)),
            "egress_gateway_pod_inet_lock": bool(item.get("egress_gateway_pod_inet_lock", False)),
            "mesh_mtls_reject_siem": bool(item.get("mesh_mtls_reject_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_service_mesh_istio_linkerd_mtls_spire_spiffe_ew_auditor",
        "standards": ["NIST SP 800-204B Microservices Security", "CNCF Service Mesh Security"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Service Mesh (Istio / Linkerd / Cilium) Strict mTLS & SPIFFE Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Mesh Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Mesh Cluster | Stack | STRICT mTLS | SPIFFE <=24h | L7 AuthZ | Egress GW | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mesh_cluster_name']} | {r['mesh_stack']} | "
            f"{'Yes' if r['global_strict_mtls_no_permiss'] else 'No'} | "
            f"{'Yes' if r['spiffe_spire_svid_short_ttl'] else 'No'} | "
            f"{'Yes' if r['default_deny_l7_authz_policy'] else 'No'} | "
            f"{'Yes' if r['egress_gateway_pod_inet_lock'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/service-mesh-istio-spiffe-mtls-sec/audit")
async def api_audit_mesh_mtls(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_service_mesh_istio_spiffe_mtls(body.get("items"))


@router.post("/network/service-mesh-istio-spiffe-mtls-sec.md", response_class=PlainTextResponse)
async def md_audit_mesh_mtls(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_service_mesh_istio_spiffe_mtls(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

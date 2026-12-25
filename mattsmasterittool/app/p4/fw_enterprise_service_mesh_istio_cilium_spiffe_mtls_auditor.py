"""Enterprise Kubernetes Service Mesh (Istio / Cilium / Linkerd) SPIFFE mTLS Auditor.

Evaluates production Kubernetes service meshes for strict PeerAuthentication
mTLS (zero permissive plaintext), SPIFFE/SPIRE short-lived SVID rotation (<24h),
default-deny L7 AuthorizationPolicy, forced egress-gateway routing, and SIEM
Envoy/Hubble deny telemetry.
Aligned with NIST SP 800-204A (Service Mesh), CNCF SPIFFE, and NSA K8s Hardening.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_K8S_MESH = [
    ("mesh_cluster", "Kubernetes service mesh cluster or namespace", "text"),
    ("mesh_platform", "Mesh (Istio Ambient/Envoy, Cilium Service Mesh, Linkerd 2.15)", "text"),
    ("strict_mtls_no_permissive", "Mesh enforces STRICT mTLS everywhere (zero PERMISSIVE plaintext namespaces)", "bool"),
    ("spiffe_svid_short_rotation", "SPIFFE/SPIRE workload SVIDs rotate automatically in <=24h", "bool"),
    ("default_deny_l7_authz", "Default-deny L7 AuthorizationPolicy enforces method, path and JWT identity", "bool"),
    ("egress_gateway_forced", "Pod external egress forced through audited Service Mesh Egress Gateway", "bool"),
    ("mesh_deny_logs_siem", "Envoy/Hubble L7 authz denies and mTLS failures streamed to SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Kubernetes service mesh mTLS & AuthZ findings", "text"),
]

_DEMO_K8S_MESH = [
    {
        "mesh_cluster": "eks-prod-us-east-istio-strict",
        "mesh_platform": "Istio 1.24 + SPIRE + Cilium eBPF",
        "strict_mtls_no_permissive": True,
        "spiffe_svid_short_rotation": True,
        "default_deny_l7_authz": True,
        "egress_gateway_forced": True,
        "mesh_deny_logs_siem": True,
    },
    {
        "mesh_cluster": "dev-k8s-permissive-mesh",
        "mesh_platform": "Istio PERMISSIVE Mode (No AuthZ Policy)",
        "strict_mtls_no_permissive": False,
        "spiffe_svid_short_rotation": False,
        "default_deny_l7_authz": False,
        "egress_gateway_forced": False,
        "mesh_deny_logs_siem": False,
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


def audit_k8s_service_mesh_mtls(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_K8S_MESH
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("strict_mtls_no_permissive", False):
            risk += 30
            notes.append("Service mesh runs in PERMISSIVE mode allowing unencrypted pod-to-pod traffic")
        if not item.get("spiffe_svid_short_rotation", False):
            risk += 20
            notes.append("Workload identity certificates lack short-lived <=24h SPIFFE/SPIRE rotation")
        if not item.get("default_deny_l7_authz", False):
            risk += 20
            notes.append("Missing default-deny L7 AuthorizationPolicy (any pod can call any service)")
        if not item.get("egress_gateway_forced", False):
            risk += 15
            notes.append("Pods bypass Service Mesh Egress Gateway with direct internet outbound access")
        if not item.get("mesh_deny_logs_siem", False):
            risk += 15
            notes.append("Envoy/Hubble L7 authorization deny telemetry not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mesh_cluster": str(item.get("mesh_cluster", "unknown")),
            "mesh_platform": str(item.get("mesh_platform", "unknown")),
            "strict_mtls_no_permissive": bool(item.get("strict_mtls_no_permissive", False)),
            "spiffe_svid_short_rotation": bool(item.get("spiffe_svid_short_rotation", False)),
            "default_deny_l7_authz": bool(item.get("default_deny_l7_authz", False)),
            "egress_gateway_forced": bool(item.get("egress_gateway_forced", False)),
            "mesh_deny_logs_siem": bool(item.get("mesh_deny_logs_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_service_mesh_istio_cilium_spiffe_mtls_auditor",
        "standards": ["NIST SP 800-204A", "CNCF SPIFFE", "NSA K8s Hardening"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Kubernetes Service Mesh (Istio / Cilium / Linkerd) SPIFFE mTLS Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Mesh Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Cluster | Mesh | Strict mTLS | SPIFFE <=24h | L7 AuthZ | Egress GW | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mesh_cluster']} | {r['mesh_platform']} | "
            f"{'Yes' if r['strict_mtls_no_permissive'] else 'No'} | "
            f"{'Yes' if r['spiffe_svid_short_rotation'] else 'No'} | "
            f"{'Yes' if r['default_deny_l7_authz'] else 'No'} | "
            f"{'Yes' if r['egress_gateway_forced'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/k8s-service-mesh-spiffe-mtls-authz/audit")
async def api_audit_k8s_mesh(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_k8s_service_mesh_mtls(body.get("items"))


@router.post("/network/k8s-service-mesh-spiffe-mtls-authz.md", response_class=PlainTextResponse)
async def md_audit_k8s_mesh(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_k8s_service_mesh_mtls(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

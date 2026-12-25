"""Enterprise Service Mesh (Istio / Cilium / Linkerd) Strict mTLS & L7 AuthZ Auditor.

Evaluates Kubernetes service-mesh security planes for cluster-wide STRICT mTLS
(zero PERMISSIVE plaintext fallback), short-lived SPIFFE/SPIRE SVID rotation
(<=24h), explicit L7 HTTP/gRPC AuthorizationPolicy allowlists, ingress/egress
gateway mTLS, and SIEM mesh-deny alerting.
Aligned with NIST SP 800-204A (Service Mesh Security) and NSA K8s Hardening.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_SERVICE_MESH = [
    ("mesh_cluster", "Kubernetes service-mesh cluster or production namespace name", "text"),
    ("mesh_platform", "Mesh Platform (Istio Ambient/Sidecar, Cilium eBPF Mesh, Linkerd Enterprise)", "text"),
    ("strict_mtls_no_permissive", "Mesh enforces STRICT mTLS cluster-wide (zero PERMISSIVE plaintext fallback)", "bool"),
    ("spiffe_svid_rotates_24h", "Workload SPIFFE/SPIRE X.509 SVIDs auto-rotate every <=24 hours", "bool"),
    ("l7_http_grpc_authz_allowlist", "Explicit L7 method+path AuthorizationPolicy allowlists (no wildcard allow-all)", "bool"),
    ("egress_gateway_mtls_governed", "External egress flows mediated through dedicated mesh Egress Gateway + mTLS", "bool"),
    ("mesh_rbac_deny_alerts_siem", "L7 AuthorizationPolicy denials and mTLS handshake failures stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified service-mesh mTLS & L7 AuthorizationPolicy findings", "text"),
]

_DEMO_MESH = [
    {
        "mesh_cluster": "eks-prod-istio-strict-mesh-01",
        "mesh_platform": "Istio 1.24 + SPIRE SVID (STRICT mTLS + L7 AuthZ + Egress GW)",
        "strict_mtls_no_permissive": True,
        "spiffe_svid_rotates_24h": True,
        "l7_http_grpc_authz_allowlist": True,
        "egress_gateway_mtls_governed": True,
        "mesh_rbac_deny_alerts_siem": True,
    },
    {
        "mesh_cluster": "aks-permissive-mesh-no-authz",
        "mesh_platform": "Permissive Service Mesh (Plaintext Fallback / No L7 AuthorizationPolicy)",
        "strict_mtls_no_permissive": False,
        "spiffe_svid_rotates_24h": False,
        "l7_http_grpc_authz_allowlist": False,
        "egress_gateway_mtls_governed": False,
        "mesh_rbac_deny_alerts_siem": False,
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


def audit_service_mesh_mtls_l7(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_MESH
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("strict_mtls_no_permissive", False):
            risk += 30
            notes.append("Mesh allows PERMISSIVE plaintext fallback between pods (mTLS bypass risk)")
        if not item.get("l7_http_grpc_authz_allowlist", False):
            risk += 25
            notes.append("Missing L7 HTTP/gRPC AuthorizationPolicy allows unrestricted east-west API calls")
        if not item.get("spiffe_svid_rotates_24h", False):
            risk += 20
            notes.append("Workload certificates lack automated <=24h SPIFFE/SPIRE SVID rotation")
        if not item.get("egress_gateway_mtls_governed", False):
            risk += 15
            notes.append("Pods bypass mesh Egress Gateway for direct internet/SaaS outbound traffic")
        if not item.get("mesh_rbac_deny_alerts_siem", False):
            risk += 10
            notes.append("Service-mesh L7 RBAC denials and mTLS errors not forwarded to SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "mesh_cluster": str(item.get("mesh_cluster", "unknown")),
            "mesh_platform": str(item.get("mesh_platform", "unknown")),
            "strict_mtls_no_permissive": bool(item.get("strict_mtls_no_permissive", False)),
            "spiffe_svid_rotates_24h": bool(item.get("spiffe_svid_rotates_24h", False)),
            "l7_http_grpc_authz_allowlist": bool(item.get("l7_http_grpc_authz_allowlist", False)),
            "egress_gateway_mtls_governed": bool(item.get("egress_gateway_mtls_governed", False)),
            "mesh_rbac_deny_alerts_siem": bool(item.get("mesh_rbac_deny_alerts_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_container_service_mesh_istio_cilium_mtls_l7_authz_auditor",
        "standards": ["NIST SP 800-204A (Service Mesh)", "NSA/CISA Kubernetes Hardening"],
        "total_clusters": len(results),
        "critical_clusters": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Service Mesh (Istio / Cilium / Linkerd) Strict mTLS & L7 AuthZ Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Mesh Clusters Audited:** {report['total_clusters']} ({report['critical_clusters']} critical)",
        "",
        "| Mesh Cluster | Platform | STRICT mTLS | <=24h SVID | L7 AuthZ | Egress GW | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['mesh_cluster']} | {r['mesh_platform']} | "
            f"{'Yes' if r['strict_mtls_no_permissive'] else 'No'} | "
            f"{'Yes' if r['spiffe_svid_rotates_24h'] else 'No'} | "
            f"{'Yes' if r['l7_http_grpc_authz_allowlist'] else 'No'} | "
            f"{'Yes' if r['egress_gateway_mtls_governed'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/service-mesh-mtls-l7-authz/audit")
async def api_audit_service_mesh(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_service_mesh_mtls_l7(body.get("items"))


@router.post("/network/service-mesh-mtls-l7-authz.md", response_class=PlainTextResponse)
async def md_audit_service_mesh(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_service_mesh_mtls_l7(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

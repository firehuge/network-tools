"""Enterprise Kubernetes Gateway API v1.x ReferenceGrant & HTTPRoute Auditor.

Evaluates cloud-native Kubernetes Gateway API v1.x deployments (Envoy Gateway,
Cilium Gateway, Istio Gateway) for least-privilege cross-namespace
ReferenceGrant scoping (preventing cross-tenant TLS Secret theft or rogue
Service hijacking), strict Gateway allowedRoutes namespace selectors, TLS 1.3
listener & BackendTLSPolicy mTLS enforcement, and SOC SIEM alerting on
unauthorized GatewayClass/HTTPRoute mutations.
Aligned with Kubernetes Gateway API Security Model & NSA/CISA K8s Hardening.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_K8S_GATEWAY_API = [
    ("k8s_gateway_cluster", "Enterprise Kubernetes Gateway API v1.x cluster & gateway domain", "text"),
    ("gateway_controller_stack", "Gateway API Stack (Envoy Gateway, Cilium Gateway, Istio, NGINX Gateway Fabric)", "text"),
    ("referencegrant_strictly_scoped", "Cross-namespace ReferenceGrants strictly scoped by object name (zero wildcard Secret access)", "bool"),
    ("allowed_routes_ns_restricted", "Gateway listeners restrict allowedRoutes via explicit namespace label selectors (no All)", "bool"),
    ("tls13_and_backend_mtls_active", "Gateway listeners enforce TLS 1.3 & BackendTLSPolicy mTLS to upstream cluster pods", "bool"),
    ("hostname_collision_policy_gated", "Admission policies block wildcard/overlapping HTTPRoute hostnames across tenant namespaces", "bool"),
    ("gateway_mutation_siem_alerts", "Unauthorized Gateway/ReferenceGrant/HTTPRoute mutations & 4xx/5xx spikes alert SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified Kubernetes Gateway API v1.x security findings", "text"),
]

_DEMO_GWAPI = [
    {
        "k8s_gateway_cluster": "prod-eks-envoy-gateway-api-v1",
        "gateway_controller_stack": "Envoy Gateway v1.2 + Kyverno (Scoped ReferenceGrant + Selector Routes + BackendTLS)",
        "referencegrant_strictly_scoped": True,
        "allowed_routes_ns_restricted": True,
        "tls13_and_backend_mtls_active": True,
        "hostname_collision_policy_gated": True,
        "gateway_mutation_siem_alerts": True,
    },
    {
        "k8s_gateway_cluster": "legacy-wildcard-all-ns-gateway",
        "gateway_controller_stack": "Permissive Gateway (allowedRoutes: All / Wildcard ReferenceGrant / Cleartext Backend)",
        "referencegrant_strictly_scoped": False,
        "allowed_routes_ns_restricted": False,
        "tls13_and_backend_mtls_active": False,
        "hostname_collision_policy_gated": False,
        "gateway_mutation_siem_alerts": False,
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


def audit_k8s_gateway_api(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_GWAPI
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("referencegrant_strictly_scoped", False):
            risk += 30
            notes.append("Overbroad ReferenceGrants allow untrusted tenant namespaces to mount shared TLS Secrets or hijack backend Services")
        if not item.get("allowed_routes_ns_restricted", False):
            risk += 25
            notes.append("Gateway listeners set to allowedRoutes: All let any namespace attach rogue HTTPRoutes to production domains")
        if not item.get("tls13_and_backend_mtls_active", False):
            risk += 20
            notes.append("Missing BackendTLSPolicy leaves ingress-to-pod traffic unencrypted inside the cluster network")
        if not item.get("hostname_collision_policy_gated", False):
            risk += 15
            notes.append("No admission guardrail against overlapping HTTPRoute hostnames enables cross-tenant traffic interception")
        if not item.get("gateway_mutation_siem_alerts", False):
            risk += 10
            notes.append("Gateway API RBAC/ReferenceGrant changes are not audited in SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "k8s_gateway_cluster": str(item.get("k8s_gateway_cluster", "unknown")),
            "gateway_controller_stack": str(item.get("gateway_controller_stack", "unknown")),
            "referencegrant_strictly_scoped": bool(item.get("referencegrant_strictly_scoped", False)),
            "allowed_routes_ns_restricted": bool(item.get("allowed_routes_ns_restricted", False)),
            "tls13_and_backend_mtls_active": bool(item.get("tls13_and_backend_mtls_active", False)),
            "hostname_collision_policy_gated": bool(item.get("hostname_collision_policy_gated", False)),
            "gateway_mutation_siem_alerts": bool(item.get("gateway_mutation_siem_alerts", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_k8s_gateway_api_referencegrant_envoy_httproute_auditor",
        "standards": ["Kubernetes Gateway API v1.x Security Model", "NSA/CISA Kubernetes Hardening"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Kubernetes Gateway API v1.x ReferenceGrant & HTTPRoute Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Gateway Clusters Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| Gateway Cluster | Controller Stack | Scoped RefGrant | NS Selector | Backend mTLS | Host Guard | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['k8s_gateway_cluster']} | {r['gateway_controller_stack']} | "
            f"{'Yes' if r['referencegrant_strictly_scoped'] else 'No'} | "
            f"{'Yes' if r['allowed_routes_ns_restricted'] else 'No'} | "
            f"{'Yes' if r['tls13_and_backend_mtls_active'] else 'No'} | "
            f"{'Yes' if r['hostname_collision_policy_gated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/k8s-gateway-api-referencegrant-sec/audit")
async def api_audit_k8s_gateway_api(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_k8s_gateway_api(body.get("items"))


@router.post("/network/k8s-gateway-api-referencegrant-sec.md", response_class=PlainTextResponse)
async def md_audit_k8s_gateway_api(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_k8s_gateway_api(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

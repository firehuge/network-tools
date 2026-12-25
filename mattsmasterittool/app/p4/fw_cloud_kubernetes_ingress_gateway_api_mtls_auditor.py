"""Kubernetes Ingress / Gateway API External TLS, WAF & Rate-Limit Auditor.

Evaluates Kubernetes north-south Ingress and Gateway API controllers for
automated TLS 1.3 rotation, backend pod mTLS, WAF + rate-limiting filters,
HTTPS-only redirects (no cleartext HTTP/80 serving), and namespace isolation.
Aligned with NIST SP 800-190, CIS Kubernetes, and OWASP API Security.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_K8S_ING = [
    ("gateway_name", "Kubernetes Ingress or Gateway API controller name", "text"),
    ("controller_stack", "Stack (Envoy Gateway, NGINX Ingress, Istio Gateway, AWS ALB)", "text"),
    ("tls13_cert_manager_auto", "External listeners enforce TLS 1.3 with automated cert-manager rotation", "bool"),
    ("upstream_backend_mtls", "Ingress-to-pod upstream connections enforce strict mTLS", "bool"),
    ("waf_rate_limit_enforced", "L7 WAF rules and per-client rate-limiting active on public routes", "bool"),
    ("http80_redirect_only", "Cleartext HTTP/80 strictly 301-redirects to HTTPS with HSTS", "bool"),
    ("cross_ns_routing_locked", "Gateway ReferenceGrants restrict cross-namespace backend routing", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified K8s Ingress / Gateway API security findings", "text"),
]

_DEMO_K8S_ING = [
    {
        "gateway_name": "prod-envoy-gateway-api-edge",
        "controller_stack": "Envoy Gateway + cert-manager + Coraza WAF",
        "tls13_cert_manager_auto": True,
        "upstream_backend_mtls": True,
        "waf_rate_limit_enforced": True,
        "http80_redirect_only": True,
        "cross_ns_routing_locked": True,
    },
    {
        "gateway_name": "staging-nginx-http-cleartext",
        "controller_stack": "Default NGINX Ingress",
        "tls13_cert_manager_auto": False,
        "upstream_backend_mtls": False,
        "waf_rate_limit_enforced": False,
        "http80_redirect_only": False,
        "cross_ns_routing_locked": False,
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


def audit_k8s_ingress_gateway(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_K8S_ING
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("tls13_cert_manager_auto", False):
            risk += 25
            notes.append("External K8s Ingress lacks TLS 1.3 or automated cert rotation")
        if not item.get("upstream_backend_mtls", False):
            risk += 20
            notes.append("Ingress-to-pod upstream traffic traverses cluster in cleartext")
        if not item.get("waf_rate_limit_enforced", False):
            risk += 20
            notes.append("No L7 WAF or per-client rate-limiting attached to Gateway routes")
        if not item.get("http80_redirect_only", False):
            risk += 15
            notes.append("Cleartext HTTP/80 serves application traffic without forced HTTPS redirect")
        if not item.get("cross_ns_routing_locked", False):
            risk += 20
            notes.append("Unrestricted cross-namespace Ingress/Gateway routing permitted")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "gateway_name": str(item.get("gateway_name", "unknown")),
            "controller_stack": str(item.get("controller_stack", "unknown")),
            "tls13_cert_manager_auto": bool(item.get("tls13_cert_manager_auto", False)),
            "upstream_backend_mtls": bool(item.get("upstream_backend_mtls", False)),
            "waf_rate_limit_enforced": bool(item.get("waf_rate_limit_enforced", False)),
            "http80_redirect_only": bool(item.get("http80_redirect_only", False)),
            "cross_ns_routing_locked": bool(item.get("cross_ns_routing_locked", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_cloud_kubernetes_ingress_gateway_api_mtls_auditor",
        "standards": ["NIST SP 800-190", "CIS Kubernetes", "OWASP API Security"],
        "total_gateways": len(results),
        "critical_gateways": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Kubernetes Ingress / Gateway API External TLS, WAF & Rate-Limit Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Gateways Audited:** {report['total_gateways']} ({report['critical_gateways']} critical)",
        "",
        "| Gateway | Stack | TLS 1.3 | Pod mTLS | WAF/Rate | NS Lock | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['gateway_name']} | {r['controller_stack']} | "
            f"{'Yes' if r['tls13_cert_manager_auto'] else 'No'} | "
            f"{'Yes' if r['upstream_backend_mtls'] else 'No'} | "
            f"{'Yes' if r['waf_rate_limit_enforced'] else 'No'} | "
            f"{'Yes' if r['cross_ns_routing_locked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/k8s-ingress-gateway-api-tls-waf/audit")
async def api_audit_k8s_ing(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_k8s_ingress_gateway(body.get("items"))


@router.post("/network/k8s-ingress-gateway-api-tls-waf.md", response_class=PlainTextResponse)
async def md_audit_k8s_ing(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_k8s_ingress_gateway(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

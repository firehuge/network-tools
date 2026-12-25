"""Kubernetes Gateway API, Ingress Controller & Service-Mesh Edge Security Auditor.

Audits Kubernetes Gateway API, Envoy Gateway, Istio IngressGateway, NGINX Ingress,
and Cilium Gateway configs against NIST SP 800-190, NSA-CISA Kubernetes Hardening Guide,
and OWASP Kubernetes Top 10.
"""
from __future__ import annotations

import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

COLS_K8S_GATEWAY = (
    ("score", "0-100 Kubernetes Gateway API & Ingress Edge Security score", "int"),
    ("grade", "Executive letter grade (A-F)"),
    ("k8s_gateway_hardened", "Whether K8s Gateway/Ingress meets NIST SP 800-190 & NSA K8s baseline", "bool"),
    ("vendor_detected", "Detected K8s Gateway / Ingress controller"),
    ("findings_count", "Total security findings detected", "int"),
    ("critical_count", "Count of critical severity findings", "int"),
    ("high_count", "Count of high severity findings", "int"),
)

_PENALTY = {"critical": 22, "high": 14, "medium": 8, "low": 4}

_VENDOR_PATTERNS = (
    ("k8s_gateway_api", re.compile(r"\b(gateway\.networking\.k8s\.io|kind:\s*Gateway|kind:\s*HTTPRoute)\b", re.I)),
    ("istio_gateway", re.compile(r"\b(istio-ingressgateway|PeerAuthentication|networking\.istio\.io)\b", re.I)),
    ("nginx_ingress", re.compile(r"\b(ingress\.kubernetes\.io|nginx\.ingress|kind:\s*Ingress)\b", re.I)),
    ("cilium_gateway", re.compile(r"\b(cilium-gateway|CiliumClusterwideNetworkPolicy)\b", re.I)),
)


def _detect_vendor(text: str) -> str:
    for name, pat in _VENDOR_PATTERNS:
        if pat.search(text):
            return name
    return "generic"


def _grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def audit_k8s_gateway_api_ingress(config_text: str, *, vendor: str | None = None) -> dict[str, Any]:
    """Audit Kubernetes Gateway API and Ingress Controller edge security posture."""
    text = config_text or ""
    detected = (vendor or "").strip().lower() or _detect_vendor(text)
    findings: list[dict[str, str]] = []

    def _add(fid: str, sev: str, title: str, control: str, remediation: str) -> None:
        findings.append({
            "id": fid,
            "severity": sev,
            "title": title,
            "control": control,
            "remediation": remediation,
        })

    # 1. Cross-namespace wildcard route attachment (allowedRoutes: All) or snippet injection
    if re.search(r"\b(from:\s*All|allow-snippet-annotations:\s*\"?true\"?|enable-snippets:\s*true)\b", text, re.I):
        _add(
            "K8GW-001",
            "critical",
            "Gateway allows unrestricted cross-namespace route attachment (from: All) or arbitrary NGINX snippet injection",
            "NSA K8s Hardening / NIST AC-4",
            "Restrict Gateway allowedRoutes to Same or explicit label Selector namespaces and disable snippet annotations.",
        )

    # 2. Missing strict mTLS between Ingress Gateway and backend workloads
    has_mtls = bool(re.search(r"\b(mode:\s*STRICT|backendTLSPolicy|mtls:\s*strict|ssl-passthrough|client-ca-secret)\b", text, re.I))
    if not has_mtls:
        _add(
            "K8GW-002",
            "high",
            "No strict mTLS or BackendTLSPolicy enforced between Ingress Gateway and backend pods",
            "NIST SP 800-190 / SC-8",
            "Enforce PeerAuthentication STRICT mTLS or Gateway API BackendTLSPolicy on all backend service hops.",
        )

    # 3. Plaintext HTTP listener without forced HTTPS redirect
    if re.search(r"\b(protocol:\s*HTTP\b|ssl-redirect:\s*\"?false\"?)\b", text, re.I) and not re.search(r"\b(RequestRedirect|https-redirect|force-ssl-redirect:\s*\"?true\"?)\b", text, re.I):
        _add(
            "K8GW-003",
            "high",
            "Plaintext HTTP listener exposed without mandatory 301/308 HTTPS redirect",
            "NIST SP 800-52r2 / SC-8",
            "Redirect all HTTP port-80 requests to HTTPS (TLS 1.2/1.3) with HSTS headers.",
        )

    # 4. Missing WAF / rate-limiting / request body-size guardrails on Gateway
    has_waf = bool(re.search(r"\b(rate-limit|RateLimitFilter|modsecurity|waf-policy|proxy-body-size|max-request-bytes)\b", text, re.I))
    if not has_waf:
        _add(
            "K8GW-004",
            "medium",
            "Kubernetes Gateway/Ingress lacks WAF, rate-limiting, or max-request-size DoS protection",
            "OWASP K8s / NIST SC-5",
            "Attach rate-limiting, body-size caps, and inline WAF policies to all internet-facing Gateway routes.",
        )

    # 5. Missing structured JSON access logging to SIEM
    has_log = bool(re.search(r"\b(access-log|json-log|audit-log|siem|otel-collector|fluentbit)\b", text, re.I))
    if not has_log:
        _add(
            "K8GW-005",
            "low",
            "Ingress/Gateway access and TLS-error logs are not shipped in structured JSON to SIEM",
            "NIST AU-2 / SI-4",
            "Enable structured JSON access logging on the Gateway controller and ship to centralized SIEM.",
        )

    penalty = sum(_PENALTY.get(f["severity"], 5) for f in findings)
    score = max(0, min(100, 100 - penalty))
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")

    return {
        "score": score,
        "grade": _grade(score),
        "k8s_gateway_hardened": score >= 80 and crit == 0,
        "vendor_detected": detected,
        "findings_count": len(findings),
        "critical_count": crit,
        "high_count": high,
        "findings": findings,
        "evaluated_at": now(),
    }


def render_k8s_gateway_markdown(result: dict[str, Any]) -> str:
    """Render Kubernetes Gateway API & Ingress Security audit as Markdown."""
    lines = [
        "# Kubernetes Gateway API & Ingress Controller Edge Security Audit",
        "",
        f"- **Score:** {result['score']}/100 (Grade **{result['grade']}**)",
        f"- **K8s Gateway Hardened:** {'YES' if result['k8s_gateway_hardened'] else 'NO'}",
        f"- **Controller Detected:** `{result['vendor_detected']}`",
        f"- **Findings:** {result['findings_count']} ({result['critical_count']} critical, {result['high_count']} high)",
        "",
        "## Findings",
        "",
    ]
    if not result["findings"]:
        lines.append("No K8s Gateway/Ingress findings detected. Meets NIST SP 800-190 & NSA K8s baseline.")
    else:
        lines.append("| ID | Severity | Finding | Control | Remediation |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in result["findings"]:
            lines.append(
                f"| `{f['id']}` | {f['severity'].upper()} | {f['title']} | {f['control']} | {f['remediation']} |"
            )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/k8s-gateway-api-ingress/audit")
async def api_k8s_gateway_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    cfg = str(body.get("config_text") or "")
    if not cfg.strip():
        raise ApiError(400, "invalid_parameter", "config_text is required")
    res = audit_k8s_gateway_api_ingress(cfg, vendor=body.get("vendor"))
    return JSONResponse(res)


@router.post("/network/k8s-gateway-api-ingress/audit.md")
async def ui_k8s_gateway_audit_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_k8s_gateway_api_ingress(
        str(form.get("config_text") or ""),
        vendor=str(form.get("vendor") or ""),
    )
    audit(u, f"Exported Kubernetes Gateway API & Ingress Audit ({res['score']}/100)")
    return Response(
        render_k8s_gateway_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-k8s-gateway-api-ingress-audit.md"'},
    )

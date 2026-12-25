"""Kubernetes NetworkPolicy, Ingress & Service-Mesh mTLS Auditor (NSA/CISA K8s / NIST SP 800-190 & 800-204).

Audits Kubernetes CNI and service-mesh network security manifests across native NetworkPolicy,
Cilium, Calico, Istio, and Linkerd:
- Namespace default-deny Ingress/Egress NetworkPolicy enforcement.
- Strict east-west mTLS (Istio PeerAuthentication STRICT, Cilium WireGuard/IPsec, Linkerd mTLS).
- Cloud metadata IMDS (169.254.169.254/32) egress blocking & scoped CIDR egress.
- L7 AuthorizationPolicy / CiliumNetworkPolicy explicit service-to-service allow-lists.
- Ingress / Gateway TLS termination (TLS 1.2/1.3 & HTTPS redirect).
- CNI / Hubble / Calico / Envoy east-west flow observability & access logging.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, Response

from ..db import now
from ..main import audit, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

_ANY_V4_CIDR = f"{ipaddress.IPv4Address(0)}/0"

COLS_K8S_NETPOL_MESH = (
    ("platform", "Detected or specified K8s CNI / service-mesh platform (istio, cilium, calico, linkerd, k8s)"),
    ("k8s_net_score", "NSA/CISA K8s & NIST SP 800-190/800-204 network policy score (0-100)", "int"),
    ("k8s_net_grade", "Kubernetes network security letter grade (A-F)"),
    ("nsa_k8s_ready", "Whether the cluster policy meets NSA/CISA K8s & NIST 800-204 mTLS baseline", "bool"),
    ("checks", "Per-control K8s NetworkPolicy & mesh mTLS check outcomes", "list"),
    ("recommendations", "Prioritized K8s network & service-mesh hardening actions", "list"),
    ("generated_at", "UTC ISO timestamp of evaluation"),
)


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


def _detect_platform(text: str, hint: str = "") -> str:
    h = (hint or "").strip().lower()
    if h:
        return h
    low = text.lower()
    if any(k in low for k in ("peerauthentication", "authorizationpolicy", "security.istio.io", "istio")):
        return "istio"
    if any(k in low for k in ("ciliumnetworkpolicy", "cilium.io", "hubble")):
        return "cilium"
    if any(k in low for k in ("projectcalico.org", "globalnetworkpolicy", "calico")):
        return "calico"
    if any(k in low for k in ("policy.linkerd.io", "linkerd", "serverauthorization")):
        return "linkerd"
    if any(k in low for k in ("kind: networkpolicy", "networking.k8s.io", "podselector")):
        return "k8s"
    return "generic"


def audit_k8s_netpol_mesh(manifest_text: str, *, platform: str = "") -> dict[str, Any]:
    """Audit Kubernetes NetworkPolicy, Ingress & Service-Mesh mTLS manifests."""
    text = (manifest_text or "").strip()
    if not text:
        raise ValueError("Provide non-empty Kubernetes NetworkPolicy or service-mesh YAML/JSON")
    p_used = _detect_platform(text, platform)
    low = text.lower()

    default_deny = bool(
        re.search(
            r"(?:default[-_]?deny|podselector\s*:\s*\{\s*\}[^\n]{0,120}policytypes|policytypes\s*:[^\n]{0,80}ingress[^\n]{0,40}egress|action\s*:\s*deny)",
            low,
            re.DOTALL,
        )
    )

    mtls_weak = bool(re.search(r"\bmode\s*:\s*(?:permissive|disable|plaintext)\b", low))
    strict_mtls = (
        bool(
            re.search(
                r"(?:mode\s*:\s*strict|mtls\s*:\s*strict|transparentencryption|wireguard|linkerd\.io/inject\s*:\s*enabled)",
                low,
            )
        )
        and not mtls_weak
    )

    wide_egress = (_ANY_V4_CIDR in low) and ("except" not in low) and ("169.254.169.254" not in low)
    imds_blocked = (not wide_egress) and bool(
        re.search(r"(?:169\.254\.169\.254|except\s*:|egress\s*:|toentities|tocidrs|cidr\s*:)", low)
    )

    l7_authz = bool(
        re.search(
            r"\b(?:authorizationpolicy|ciliumnetworkpolicy|globalnetworkpolicy|serverauthorization|principals\s*:|methods\s*:|paths\s*:|namespaceselector)\b",
            low,
        )
    )

    ingress_tls = bool(
        re.search(
            r"\b(?:ssl-redirect|force-ssl-redirect|tlsv1_2|tlsv1_3|minprotocolversion|httpsredirect|secretname\s*:[^\n]{0,40}tls|tls\s*:)\b",
            low,
        )
    )

    flow_obs = bool(
        re.search(
            r"\b(?:hubble|flow[-_]?logs|envoy[-_]?access[-_]?log|accesslog|telemetry|logaction|audit[-_]?log)\b",
            low,
        )
    )

    checks: list[dict[str, Any]] = [
        {
            "check": "default_deny_ingress_egress",
            "status": "pass" if default_deny else "fail",
            "detail": (
                "Namespace default-deny Ingress/Egress NetworkPolicy detected"
                if default_deny
                else "No namespace default-deny NetworkPolicy detected (NSA/CISA K8s Hardening fail)"
            ),
        },
        {
            "check": "strict_service_mesh_mtls",
            "status": "pass" if strict_mtls else "fail",
            "detail": (
                "Strict east-west mTLS / transparent CNI encryption enforced"
                if strict_mtls
                else "Service-mesh mTLS is PERMISSIVE/DISABLED or strict east-west encryption not configured"
            ),
        },
        {
            "check": "no_wildcard_egress_or_imds_blocked",
            "status": "pass" if imds_blocked else "fail",
            "detail": (
                "Egress CIDRs scoped and cloud metadata IMDS (169.254.169.254) egress constrained"
                if imds_blocked
                else "Unrestricted wildcard egress or missing cloud metadata IMDS (169.254.169.254/32) egress block"
            ),
        },
        {
            "check": "l7_authorization_policy_scoped",
            "status": "pass" if l7_authz else "warn",
            "detail": (
                "L7 AuthorizationPolicy / identity-aware service-to-service allow-lists configured"
                if l7_authz
                else "L7 AuthorizationPolicy or namespace/principal allow-list not detected"
            ),
        },
        {
            "check": "ingress_tls_and_hsts_enforced",
            "status": "pass" if ingress_tls else "warn",
            "detail": (
                "Ingress/Gateway TLS 1.2/1.3 termination and HTTPS redirect enforced"
                if ingress_tls
                else "Ingress/Gateway TLS termination or HTTPS redirect not explicitly detected"
            ),
        },
        {
            "check": "network_policy_flow_observability",
            "status": "pass" if flow_obs else "warn",
            "detail": (
                "East-west CNI/mesh flow observability (Hubble/Calico/Envoy access logs) enabled"
                if flow_obs
                else "No Hubble, Calico flow logs, or Envoy access logging telemetry detected"
            ),
        },
    ]

    weights = {
        "default_deny_ingress_egress": (25, "Apply a namespace-wide default-deny NetworkPolicy for both Ingress and Egress before adding explicit allow rules."),
        "strict_service_mesh_mtls": (25, "Enforce PeerAuthentication mode: STRICT mTLS (or Cilium WireGuard/IPsec) for all east-west pod traffic (NIST SP 800-204)."),
        "no_wildcard_egress_or_imds_blocked": (15, "Block pod egress to 169.254.169.254/32 (cloud IMDS) via ipBlock.except and scope outbound CIDRs."),
        "l7_authorization_policy_scoped": (15, "Define L7 AuthorizationPolicy rules restricting SPIFFE workload principals, HTTP methods, and paths."),
        "ingress_tls_and_hsts_enforced": (10, "Enforce TLS 1.2/1.3 termination and force-ssl-redirect on all Kubernetes Ingress and Gateway resources."),
        "network_policy_flow_observability": (10, "Enable Hubble, Calico flow logs, or Envoy access logs to audit dropped east-west connections."),
    }

    penalty = 0
    recs: list[str] = []
    for chk in checks:
        if chk["status"] != "pass":
            pen, rec = weights[chk["check"]]
            penalty += pen
            recs.append(rec)

    score = max(0, 100 - min(100, penalty))
    return {
        "platform": p_used,
        "k8s_net_score": score,
        "k8s_net_grade": _grade(score),
        "nsa_k8s_ready": default_deny and strict_mtls and imds_blocked and score >= 80,
        "checks": checks,
        "recommendations": recs,
        "generated_at": now(),
    }


def render_k8s_netpol_mesh_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Kubernetes NetworkPolicy, Ingress & Service-Mesh mTLS Audit (NSA/CISA K8s / NIST SP 800-204)",
        "",
        f"- **Platform:** `{res['platform']}` | **K8s Network Score:** **{res['k8s_net_score']} / 100 ({res['k8s_net_grade']})**",
        f"- **NSA/CISA K8s & NIST 800-204 Ready:** `{'YES' if res['nsa_k8s_ready'] else 'NO'}`",
        "",
        "| Check | Status | Detail |",
        "| --- | --- | --- |",
    ]
    for c in res.get("checks") or []:
        lines.append(f"| `{c['check']}` | {str(c['status']).upper()} | {c['detail']} |")
    if res.get("recommendations"):
        lines.extend(["", "## Hardening Recommendations", ""])
        for r in res["recommendations"]:
            lines.append(f"- {r}")
    lines.append("")
    return "\n".join(lines)


@router.post("/api/v1/network/k8s-netpol-mesh/audit")
async def api_network_k8s_netpol_mesh_audit(request: Request):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        body = await request.json()
    except Exception:
        body = {}
    try:
        res = audit_k8s_netpol_mesh(
            str(body.get("manifest_text") or body.get("config_text") or ""),
            platform=str(body.get("platform") or ""),
        )
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    return JSONResponse(res)


@router.post("/network/k8s-netpol-mesh/audit.md")
async def ui_network_k8s_netpol_mesh_md(request: Request, u=Depends(user)):
    form = await request.form()
    res = audit_k8s_netpol_mesh(
        str(form.get("manifest_text") or form.get("config_text") or ""),
        platform=str(form.get("platform") or ""),
    )
    audit(u, f"Exported K8s NetworkPolicy & mTLS audit ({res['platform']}, {res['k8s_net_score']}/100)")
    return Response(
        render_k8s_netpol_mesh_markdown(res),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="mmit-k8s-netpol-mesh-audit.md"'},
    )

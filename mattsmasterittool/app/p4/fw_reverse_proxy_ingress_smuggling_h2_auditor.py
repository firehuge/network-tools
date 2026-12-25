"""Reverse Proxy, HTTP Request Smuggling & HTTP/2 Rapid-Reset DoS Auditor.

Evaluates edge reverse proxies (NGINX, Envoy, HAProxy, F5, Cloudflare) for strict
RFC 9112 header normalization (CL.TE/TE.CL smuggling defense), HTTP/2 Rapid-Reset
stream rate limiting, edge X-Forwarded-For sanitization, backend mTLS, and strict
upstream timeouts.
Aligned with OWASP HTTP Smuggling, CISA KEV, and NIST SP 800-53 SC-5.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_RPROXY_H2 = [
    ("ingress_proxy", "Edge reverse proxy or ingress tier name", "text"),
    ("proxy_engine", "Proxy software (Envoy, NGINX, HAProxy, F5)", "text"),
    ("rfc9112_strict_parsing", "Strict RFC 9112 parsing rejects ambiguous CL/TE headers", "bool"),
    ("h2_rapid_reset_mitigated", "HTTP/2 Rapid-Reset RST_STREAM rate limit enforced", "bool"),
    ("xff_edge_sanitized", "Untrusted client X-Forwarded-For/Host headers stripped at edge", "bool"),
    ("upstream_mtls_pinned", "Backend proxy-to-origin connections enforce mTLS", "bool"),
    ("upstream_timeout_sec", "Upstream header/body timeout in seconds (<=30s)", "int"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified reverse-proxy security findings", "text"),
]

_DEMO_PROXIES = [
    {
        "ingress_proxy": "edge-envoy-prod-mesh",
        "proxy_engine": "Envoy 1.31",
        "rfc9112_strict_parsing": True,
        "h2_rapid_reset_mitigated": True,
        "xff_edge_sanitized": True,
        "upstream_mtls_pinned": True,
        "upstream_timeout_sec": 15,
    },
    {
        "ingress_proxy": "legacy-nginx-portal-dmz",
        "proxy_engine": "NGINX Legacy",
        "rfc9112_strict_parsing": False,
        "h2_rapid_reset_mitigated": False,
        "xff_edge_sanitized": False,
        "upstream_mtls_pinned": False,
        "upstream_timeout_sec": 180,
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


def audit_reverse_proxy_smuggling(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PROXIES
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("rfc9112_strict_parsing", False):
            risk += 25
            notes.append("Permissive HTTP parser vulnerable to CL.TE/TE.CL request smuggling")
        if not item.get("h2_rapid_reset_mitigated", False):
            risk += 25
            notes.append("Missing HTTP/2 Rapid-Reset RST_STREAM rate-limit defense")
        if not item.get("xff_edge_sanitized", False):
            risk += 20
            notes.append("Client-supplied X-Forwarded-For/Host headers trusted unstripped")
        if not item.get("upstream_mtls_pinned", False):
            risk += 15
            notes.append("Proxy-to-origin backend lacks mTLS verification")
        tmo = int(item.get("upstream_timeout_sec", 999))
        if tmo > 30:
            risk += 15
            notes.append(f"Upstream timeout {tmo}s exceeds 30s Slowloris guardrail")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "ingress_proxy": str(item.get("ingress_proxy", "unknown")),
            "proxy_engine": str(item.get("proxy_engine", "unknown")),
            "rfc9112_strict_parsing": bool(item.get("rfc9112_strict_parsing", False)),
            "h2_rapid_reset_mitigated": bool(item.get("h2_rapid_reset_mitigated", False)),
            "xff_edge_sanitized": bool(item.get("xff_edge_sanitized", False)),
            "upstream_mtls_pinned": bool(item.get("upstream_mtls_pinned", False)),
            "upstream_timeout_sec": tmo,
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_reverse_proxy_ingress_smuggling_h2_auditor",
        "standards": ["OWASP HTTP Smuggling", "CISA KEV", "NIST SP 800-53 SC-5"],
        "total_proxies": len(results),
        "critical_proxies": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Reverse Proxy HTTP Smuggling & HTTP/2 Rapid-Reset Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Proxies Audited:** {report['total_proxies']} ({report['critical_proxies']} critical)",
        "",
        "| Proxy | Engine | RFC9112 | H2 Reset Guard | XFF Strip | mTLS | Timeout (s) | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | ---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['ingress_proxy']} | {r['proxy_engine']} | "
            f"{'Yes' if r['rfc9112_strict_parsing'] else 'No'} | "
            f"{'Yes' if r['h2_rapid_reset_mitigated'] else 'No'} | "
            f"{'Yes' if r['xff_edge_sanitized'] else 'No'} | "
            f"{'Yes' if r['upstream_mtls_pinned'] else 'No'} | {r['upstream_timeout_sec']} | "
            f"{r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/reverse-proxy-smuggling-h2/audit")
async def api_audit_rproxy(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_reverse_proxy_smuggling(body.get("items"))


@router.post("/network/reverse-proxy-smuggling-h2.md", response_class=PlainTextResponse)
async def md_audit_rproxy(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_reverse_proxy_smuggling(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

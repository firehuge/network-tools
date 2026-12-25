"""Enterprise Edge Reverse Proxy (Envoy / NGINX / HAProxy) HTTP Smuggling & H2 Auditor.

Evaluates internet-facing reverse proxies for strict RFC 9112 CL/TE request-
smuggling rejection, HTTP/2 Rapid-Reset & H3 stream-concurrency caps, untrusted
X-Forwarded-For/X-Real-IP header stripping, backend mTLS upstream verification,
and SIEM smuggling/H2-flood alerting.
Aligned with RFC 9112 HTTP/1.1 Security, CISA H2 Rapid-Reset Advisory & OWASP.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_EDGE_PROXY = [
    ("proxy_tier_name", "Enterprise edge reverse proxy or ingress gateway tier", "text"),
    ("proxy_stack", "Reverse Proxy Stack (Envoy, NGINX Plus, HAProxy Enterprise, F5 NGINX Ingress)", "text"),
    ("http_smuggling_clte_strict_block", "Strict RFC 9112 parser rejects ambiguous Content-Length/Transfer-Encoding smuggling", "bool"),
    ("h2_rapid_reset_stream_caps_on", "HTTP/2 Rapid-Reset (RST_STREAM) rate caps and max-concurrent-stream limits enforced", "bool"),
    ("xff_trusted_edge_strip_enforced", "Untrusted client X-Forwarded-For / X-Real-IP headers stripped to prevent IP-ACL spoofing", "bool"),
    ("upstream_backend_mtls_verified", "Proxy-to-origin upstream connections enforce mTLS with strict SAN/CA validation", "bool"),
    ("smuggling_h2_flood_siem", "HTTP desync attempts, header-spoof anomalies and H2 RST floods alert SOC SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified edge reverse proxy HTTP smuggling & H2 security findings", "text"),
]

_DEMO_PROXY = [
    {
        "proxy_tier_name": "prod-envoy-ingress-rfc9112-mtls",
        "proxy_stack": "Envoy 1.31 Enterprise (Strict CL/TE + H2 Reset Cap + XFF Strip + Backend mTLS)",
        "http_smuggling_clte_strict_block": True,
        "h2_rapid_reset_stream_caps_on": True,
        "xff_trusted_edge_strip_enforced": True,
        "upstream_backend_mtls_verified": True,
        "smuggling_h2_flood_siem": True,
    },
    {
        "proxy_tier_name": "legacy-nginx-permissive-xff-plaintext-origin",
        "proxy_stack": "Unpatched Reverse Proxy (Permissive CL/TE / Trusts Client XFF / Plaintext Origin)",
        "http_smuggling_clte_strict_block": False,
        "h2_rapid_reset_stream_caps_on": False,
        "xff_trusted_edge_strip_enforced": False,
        "upstream_backend_mtls_verified": False,
        "smuggling_h2_flood_siem": False,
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


def audit_edge_proxy_http_smuggling_h2(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_PROXY
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("http_smuggling_clte_strict_block", False):
            risk += 30
            notes.append("Permissive CL/TE parsing enables HTTP request smuggling, cache poisoning & session hijacking")
        if not item.get("h2_rapid_reset_stream_caps_on", False):
            risk += 25
            notes.append("Missing HTTP/2 Rapid-Reset caps leaves edge proxies vulnerable to single-host L7 DoS")
        if not item.get("xff_trusted_edge_strip_enforced", False):
            risk += 20
            notes.append("Trusting client-supplied X-Forwarded-For lets external attackers bypass admin IP allowlists")
        if not item.get("upstream_backend_mtls_verified", False):
            risk += 15
            notes.append("Unverified/plaintext proxy-to-origin links risk internal MITM & direct-to-origin WAF bypass")
        if not item.get("smuggling_h2_flood_siem", False):
            risk += 10
            notes.append("HTTP desync and H2 flood telemetry not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "proxy_tier_name": str(item.get("proxy_tier_name", "unknown")),
            "proxy_stack": str(item.get("proxy_stack", "unknown")),
            "http_smuggling_clte_strict_block": bool(item.get("http_smuggling_clte_strict_block", False)),
            "h2_rapid_reset_stream_caps_on": bool(item.get("h2_rapid_reset_stream_caps_on", False)),
            "xff_trusted_edge_strip_enforced": bool(item.get("xff_trusted_edge_strip_enforced", False)),
            "upstream_backend_mtls_verified": bool(item.get("upstream_backend_mtls_verified", False)),
            "smuggling_h2_flood_siem": bool(item.get("smuggling_h2_flood_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_reverse_proxy_envoy_nginx_haproxy_http_smuggling_h2_auditor",
        "standards": ["RFC 9112 HTTP/1.1 Security", "CISA H2 Rapid-Reset Advisory", "OWASP Proxy Hardening"],
        "total_tiers": len(results),
        "critical_tiers": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Edge Reverse Proxy (Envoy / NGINX / HAProxy) HTTP Smuggling & H2 Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Proxy Tiers Audited:** {report['total_tiers']} ({report['critical_tiers']} critical)",
        "",
        "| Proxy Tier | Stack | CL/TE Strict | H2 Cap | XFF Strip | Origin mTLS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['proxy_tier_name']} | {r['proxy_stack']} | "
            f"{'Yes' if r['http_smuggling_clte_strict_block'] else 'No'} | "
            f"{'Yes' if r['h2_rapid_reset_stream_caps_on'] else 'No'} | "
            f"{'Yes' if r['xff_trusted_edge_strip_enforced'] else 'No'} | "
            f"{'Yes' if r['upstream_backend_mtls_verified'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/edge-proxy-http-smuggling-h2-sec/audit")
async def api_audit_edge_proxy(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_edge_proxy_http_smuggling_h2(body.get("items"))


@router.post("/network/edge-proxy-http-smuggling-h2-sec.md", response_class=PlainTextResponse)
async def md_audit_edge_proxy(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_edge_proxy_http_smuggling_h2(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

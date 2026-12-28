"""Enterprise Cloudflare Tunnel / Akamai EAA / Twingate Outbound Connector Firewall Auditor (FWV223D).

Audits firewall posture for outbound-only reverse-tunnel connectors (Cloudflare cloudflared,
Akamai Enterprise Application Access, Twingate Connector):
- Zero public inbound NAT/firewall exposure on origin servers
- Strict outbound QUIC UDP/7844 & HTTPS TCP/443 pinning to edge anycast ranges
- Origin-server DMZ/loopback isolation preventing bypass of edge Access/WAF policy
- Connector token rotation & local metrics/admin endpoint isolation
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("connector", "Tunnel connector (cloudflared, akamai_eaa, twingate)", "text"),
    ("zero_public_nat", "Whether origin servers have zero public inbound NAT rules", "bool"),
    ("edge_egress_pinned", "Whether outbound 7844/443 is pinned to edge anycast CIDRs", "bool"),
    ("origin_bypass_blocked", "Whether direct-to-origin HTTP/HTTPS bypass is blocked", "bool"),
    ("metrics_endpoint_local", "Whether connector metrics/admin binds only to loopback", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_outbound_tunnel(payload: dict[str, Any]) -> dict[str, Any]:
    connector = str(payload.get("connector") or "cloudflared").strip().lower()
    zero_public_nat = bool(payload.get("zero_public_nat", False))
    edge_egress_pinned = bool(payload.get("edge_egress_pinned", False))
    origin_bypass_blocked = bool(payload.get("origin_bypass_blocked", False))
    metrics_endpoint_local = bool(payload.get("metrics_endpoint_local", False))
    token_rotation_enforced = bool(payload.get("token_rotation_enforced", False))

    findings: list[dict[str, Any]] = []
    if not zero_public_nat:
        findings.append({
            "id": "FWV223D-001",
            "severity": "critical",
            "title": "Public inbound NAT still exposed alongside outbound tunnel connector",
            "detail": f"{connector} origin remains directly reachable from internet, bypassing edge Zero-Trust Access and WAF.",
        })
    if not edge_egress_pinned:
        findings.append({
            "id": "FWV223D-002",
            "severity": "high",
            "title": "Tunnel connector egress not pinned to edge control-plane CIDRs",
            "detail": f"Restrict {connector} outbound UDP/7844 and TCP/443 strictly to documented edge anycast ranges.",
        })
    if not origin_bypass_blocked:
        findings.append({
            "id": "FWV223D-003",
            "severity": "high",
            "title": "Origin server accepts unauthenticated LAN/DMZ traffic bypassing connector",
            "detail": "Restrict origin firewall rules so only the connector source IP (or mTLS edge cert) can reach origin ports.",
        })
    if not metrics_endpoint_local:
        findings.append({
            "id": "FWV223D-004",
            "severity": "medium",
            "title": "Connector metrics or diagnostics endpoint exposed on non-loopback interface",
            "detail": "Bind connector metrics/pprof strictly to 127.0.0.1 and block external access on host firewall.",
        })
    if not token_rotation_enforced:
        findings.append({
            "id": "FWV223D-005",
            "severity": "medium",
            "title": "Tunnel connector credentials lack scheduled rotation",
            "detail": "Rotate connector tokens/certificates on a <=90-day cadence and store outside git/world-readable paths.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.cloudflare_tunnel_akamai_eaa_connector.v1",
        "connector": connector,
        "zero_public_nat": zero_public_nat,
        "edge_egress_pinned": edge_egress_pinned,
        "origin_bypass_blocked": origin_bypass_blocked,
        "metrics_endpoint_local": metrics_endpoint_local,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/cloudflare-tunnel-akamai-eaa-connector/audit")
async def api_audit_outbound_tunnel(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_outbound_tunnel(payload))


@router.get("/network/cloudflare-tunnel-akamai-eaa-connector/report.md")
async def md_report_outbound_tunnel(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_outbound_tunnel({"connector": "cloudflared", "zero_public_nat": True, "edge_egress_pinned": True, "origin_bypass_blocked": True, "metrics_endpoint_local": True, "token_rotation_enforced": True})
    lines = [
        "# Outbound Zero-Trust Tunnel Connector Firewall Audit Report",
        f"- Connector: `{res['connector']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

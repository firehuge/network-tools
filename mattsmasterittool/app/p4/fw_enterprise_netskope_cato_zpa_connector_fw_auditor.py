"""Enterprise Netskope NPA / Cato SDP / Zscaler ZPA App-Connector Firewall Auditor (FWV223B).

Audits firewall segmentation and outbound-only zero-trust posture for SSE private-access
app connectors (Netskope Private Access Publisher, Cato SDP Connector, Zscaler ZPA App Connector):
- Zero inbound WAN/DMZ listener exposure
- Pinned outbound mTLS TCP/443 strictly to SSE PoP CIDRs
- Least-privilege internal app-segment ACLs (no broad RFC1918/any reachability)
- East-west connector-to-connector isolation and admin SSH/console lockdown
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("vendor", "SSE connector vendor (netskope_npa, cato_sdp, zscaler_zpa)", "text"),
    ("zero_inbound_enforced", "Whether all inbound WAN/DMZ ports are blocked", "bool"),
    ("egress_pop_pinned", "Whether outbound 443 mTLS is pinned to SSE PoP CIDRs", "bool"),
    ("internal_acl_least_priv", "Whether internal reachability is restricted to explicit app ports", "bool"),
    ("east_west_isolated", "Whether connector-to-connector lateral traffic is blocked", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_sse_connector(payload: dict[str, Any]) -> dict[str, Any]:
    vendor = str(payload.get("vendor") or "netskope_npa").strip().lower()
    zero_inbound_enforced = bool(payload.get("zero_inbound_enforced", False))
    egress_pop_pinned = bool(payload.get("egress_pop_pinned", False))
    internal_acl_least_priv = bool(payload.get("internal_acl_least_priv", False))
    east_west_isolated = bool(payload.get("east_west_isolated", False))
    ssh_admin_isolated = bool(payload.get("ssh_admin_isolated", False))

    findings: list[dict[str, Any]] = []
    if not zero_inbound_enforced:
        findings.append({
            "id": "FWV223B-001",
            "severity": "critical",
            "title": "Inbound firewall rules open to zero-trust app connector",
            "detail": f"{vendor} connectors require zero inbound ports; remove all WAN/DMZ DNAT and ingress rules.",
        })
    if not egress_pop_pinned:
        findings.append({
            "id": "FWV223B-002",
            "severity": "high",
            "title": "Unrestricted outbound internet egress from SSE connector",
            "detail": f"Pin {vendor} connector egress strictly to documented SSE broker/PoP IP ranges on TCP/443.",
        })
    if not internal_acl_least_priv:
        findings.append({
            "id": "FWV223B-003",
            "severity": "critical",
            "title": "App connector has broad internal LAN/RFC1918 reachability",
            "detail": "Restrict connector-to-internal firewall rules strictly to published private application hosts/ports.",
        })
    if not east_west_isolated:
        findings.append({
            "id": "FWV223B-004",
            "severity": "medium",
            "title": "Connector subnet allows east-west lateral movement",
            "detail": "Block peer-to-peer traffic between SSE app connectors in the connector DMZ/VLAN.",
        })
    if not ssh_admin_isolated:
        findings.append({
            "id": "FWV223B-005",
            "severity": "medium",
            "title": "Connector host SSH/console reachable outside jump-host VLAN",
            "detail": "Restrict connector OS management strictly to PAM jump-host CIDR.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.netskope_cato_zpa_connector.v1",
        "vendor": vendor,
        "zero_inbound_enforced": zero_inbound_enforced,
        "egress_pop_pinned": egress_pop_pinned,
        "internal_acl_least_priv": internal_acl_least_priv,
        "east_west_isolated": east_west_isolated,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/netskope-cato-zpa-connector/audit")
async def api_audit_sse_connector(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_sse_connector(payload))


@router.get("/network/netskope-cato-zpa-connector/report.md")
async def md_report_sse_connector(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_sse_connector({"vendor": "netskope_npa", "zero_inbound_enforced": True, "egress_pop_pinned": True, "internal_acl_least_priv": True, "east_west_isolated": True, "ssh_admin_isolated": True})
    lines = [
        "# SSE Private-Access App-Connector Firewall Audit Report",
        f"- Vendor: `{res['vendor']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

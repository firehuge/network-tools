"""Enterprise Cradlepoint / Peplink / Digi 5G-LTE Branch Failover Firewall Auditor (FWV222C).

Audits firewall and WAN-failover security posture for enterprise cellular routers
(Cradlepoint NetCloud, Peplink InControl 2, Digi Remote Manager):
- Public cellular SIM static-IP inbound management exposure
- Private carrier APN / IPSec IKEv2 full-tunnel failover enforcement
- Split-tunnel DNS/internet leak during primary WAN failover
- Cloud controller egress pinning and out-of-band serial console isolation
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("vendor", "Cellular router vendor (cradlepoint, peplink, digi)", "text"),
    ("wan_mgmt_blocked", "Whether inbound management on cellular WAN is blocked", "bool"),
    ("private_apn_or_ikev2", "Whether private APN or IPSec IKEv2 tunnel is enforced", "bool"),
    ("split_tunnel_blocked", "Whether failover split-tunnel egress is blocked", "bool"),
    ("controller_egress_pinned", "Whether NetCloud/InControl/Digi egress is pinned", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_cellular_oob(payload: dict[str, Any]) -> dict[str, Any]:
    vendor = str(payload.get("vendor") or "cradlepoint").strip().lower()
    wan_mgmt_blocked = bool(payload.get("wan_mgmt_blocked", False))
    private_apn_or_ikev2 = bool(payload.get("private_apn_or_ikev2", False))
    split_tunnel_blocked = bool(payload.get("split_tunnel_blocked", False))
    controller_egress_pinned = bool(payload.get("controller_egress_pinned", False))
    oob_console_isolated = bool(payload.get("oob_console_isolated", False))

    findings: list[dict[str, Any]] = []
    if not wan_mgmt_blocked:
        findings.append({
            "id": "FWV222C-001",
            "severity": "critical",
            "title": "Inbound management exposed on cellular 5G/LTE WAN interface",
            "detail": f"{vendor} allows HTTPS/SSH management from public cellular SIM IP; drop all unsolicited WAN ingress.",
        })
    if not private_apn_or_ikev2:
        findings.append({
            "id": "FWV222C-002",
            "severity": "high",
            "title": "Failover traffic traverses public carrier APN without IPSec IKEv2",
            "detail": "Enforce private carrier APN or FIPS-grade IPSec IKEv2/AES-GCM tunnel to hub firewall on failover.",
        })
    if not split_tunnel_blocked:
        findings.append({
            "id": "FWV222C-003",
            "severity": "high",
            "title": "Branch cellular failover permits uninspected split-tunnel DIA",
            "detail": "Route all failover branch traffic through hub NGFW or SSE inspection to prevent DLP/policy bypass.",
        })
    if not controller_egress_pinned:
        findings.append({
            "id": "FWV222C-004",
            "severity": "medium",
            "title": "Unpinned cloud-controller management egress",
            "detail": f"Pin {vendor} management plane strictly to documented cloud controller FQDNs/CIDRs.",
        })
    if not oob_console_isolated:
        findings.append({
            "id": "FWV222C-005",
            "severity": "medium",
            "title": "Out-of-band serial/console bridge not isolated from LAN",
            "detail": "Segment cellular OOB serial console access strictly to dedicated jump-host VLAN.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.cradlepoint_peplink_digi_cellular_oob.v1",
        "vendor": vendor,
        "wan_mgmt_blocked": wan_mgmt_blocked,
        "private_apn_or_ikev2": private_apn_or_ikev2,
        "split_tunnel_blocked": split_tunnel_blocked,
        "controller_egress_pinned": controller_egress_pinned,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/cradlepoint-peplink-digi-cellular-oob/audit")
async def api_audit_cellular_oob(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_cellular_oob(payload))


@router.get("/network/cradlepoint-peplink-digi-cellular-oob/report.md")
async def md_report_cellular_oob(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_cellular_oob({"vendor": "cradlepoint", "wan_mgmt_blocked": True, "private_apn_or_ikev2": True, "split_tunnel_blocked": True, "controller_egress_pinned": True, "oob_console_isolated": True})
    lines = [
        "# Cellular 5G/LTE Branch Failover Firewall Audit Report",
        f"- Vendor: `{res['vendor']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

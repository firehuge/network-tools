"""Enterprise L2VPN / VPLS / EVPN-VPWS Pseudowire Isolation Auditor.

Evaluates carrier-grade and multi-tenant L2VPN / VPLS / EVPN-VPWS pseudowires
(RFC 7432, RFC 4762, RFC 4385) for strict per-tenant split-horizon isolation,
MPLS pseudowire Control Word (RFC 4385) preventing ECMP reordering and label
spoofing, per-Attachment-Circuit MAC limits and BUM storm control, edge MPLS
label filtering, and SIEM alerting on MAC-move flapping or pseudowire drops.
Aligned with IETF RFC 7432 (EVPN), RFC 4385 (PW Control Word) & NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_L2VPN_PW = [
    ("l2vpn_fabric_domain", "Enterprise L2VPN / VPLS / EVPN-VPWS pseudowire domain", "text"),
    ("l2vpn_platform_stack", "L2VPN Stack (IOS-XR EVPN-VPWS, Junos VPLS, Nokia SR-OS L2VPN)", "text"),
    ("pw_control_word_rfc4385_on", "Pseudowire Control Word (RFC 4385) enforced to prevent payload spoofing & ECMP misordering", "bool"),
    ("ac_mac_limit_bum_storm_ctrl", "Per-Attachment-Circuit MAC-table limits & BUM broadcast storm-control active", "bool"),
    ("tenant_split_horizon_isolated", "Strict per-tenant EVI/VFI split-horizon & VLAN translation isolation enforced", "bool"),
    ("edge_mpls_label_spoof_blocked", "Untrusted CE-facing interfaces drop externally injected MPLS-labeled frames", "bool"),
    ("mac_flap_pw_tamper_siem", "MAC-mobility flapping, MAC-limit violations & pseudowire state alerts sent to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified L2VPN / VPLS / EVPN-VPWS pseudowire security findings", "text"),
]

_DEMO_L2VPN = [
    {
        "l2vpn_fabric_domain": "prod-evpn-vpws-multitenant-core",
        "l2vpn_platform_stack": "IOS-XR / Junos EVPN-VPWS (RFC 4385 CW + MAC Limits + CE MPLS Drop + Split-Horizon)",
        "pw_control_word_rfc4385_on": True,
        "ac_mac_limit_bum_storm_ctrl": True,
        "tenant_split_horizon_isolated": True,
        "edge_mpls_label_spoof_blocked": True,
        "mac_flap_pw_tamper_siem": True,
    },
    {
        "l2vpn_fabric_domain": "legacy-unbounded-vpls-bridge",
        "l2vpn_platform_stack": "Legacy VPLS (No Control Word / Unbounded MAC Learning / No BUM Storm Control)",
        "pw_control_word_rfc4385_on": False,
        "ac_mac_limit_bum_storm_ctrl": False,
        "tenant_split_horizon_isolated": False,
        "edge_mpls_label_spoof_blocked": False,
        "mac_flap_pw_tamper_siem": False,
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


def audit_l2vpn_pseudowire_isolation(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_L2VPN
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("edge_mpls_label_spoof_blocked", False):
            risk += 30
            notes.append("CE-facing ports accepting external MPLS labels allow cross-tenant VFI/pseudowire label-spoofing hops")
        if not item.get("ac_mac_limit_bum_storm_ctrl", False):
            risk += 25
            notes.append("Unbounded MAC learning and missing BUM storm control expose PE switches to CAM exhaustion and L2 DoS")
        if not item.get("pw_control_word_rfc4385_on", False):
            risk += 20
            notes.append("Missing RFC 4385 Control Word allows IP-nibble misidentification and pseudowire packet injection")
        if not item.get("tenant_split_horizon_isolated", False):
            risk += 15
            notes.append("Weak EVI/VFI split-horizon or shared bridge domains risk cross-tenant L2 frame leakage")
        if not item.get("mac_flap_pw_tamper_siem", False):
            risk += 10
            notes.append("MAC-move flapping and pseudowire violation events are not forwarded to SOC SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "l2vpn_fabric_domain": str(item.get("l2vpn_fabric_domain", "unknown")),
            "l2vpn_platform_stack": str(item.get("l2vpn_platform_stack", "unknown")),
            "pw_control_word_rfc4385_on": bool(item.get("pw_control_word_rfc4385_on", False)),
            "ac_mac_limit_bum_storm_ctrl": bool(item.get("ac_mac_limit_bum_storm_ctrl", False)),
            "tenant_split_horizon_isolated": bool(item.get("tenant_split_horizon_isolated", False)),
            "edge_mpls_label_spoof_blocked": bool(item.get("edge_mpls_label_spoof_blocked", False)),
            "mac_flap_pw_tamper_siem": bool(item.get("mac_flap_pw_tamper_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_l2vpn_vpls_evpn_vpws_pseudowire_isolation_auditor",
        "standards": ["IETF RFC 7432 (EVPN)", "IETF RFC 4385 (PW Control Word)", "NIST SP 800-53 SC-7"],
        "total_domains": len(results),
        "critical_domains": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise L2VPN / VPLS / EVPN-VPWS Pseudowire Isolation Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **L2VPN Domains Audited:** {report['total_domains']} ({report['critical_domains']} critical)",
        "",
        "| L2VPN Domain | Platform Stack | RFC 4385 CW | MAC/BUM Limit | Split-Horizon | CE MPLS Drop | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['l2vpn_fabric_domain']} | {r['l2vpn_platform_stack']} | "
            f"{'Yes' if r['pw_control_word_rfc4385_on'] else 'No'} | "
            f"{'Yes' if r['ac_mac_limit_bum_storm_ctrl'] else 'No'} | "
            f"{'Yes' if r['tenant_split_horizon_isolated'] else 'No'} | "
            f"{'Yes' if r['edge_mpls_label_spoof_blocked'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/l2vpn-vpls-evpn-vpws-pseudowire-sec/audit")
async def api_audit_l2vpn_pw(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_l2vpn_pseudowire_isolation(body.get("items"))


@router.post("/network/l2vpn-vpls-evpn-vpws-pseudowire-sec.md", response_class=PlainTextResponse)
async def md_audit_l2vpn_pw(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_l2vpn_pseudowire_isolation(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

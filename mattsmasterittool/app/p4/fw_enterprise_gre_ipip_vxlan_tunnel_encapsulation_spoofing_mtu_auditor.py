"""Enterprise Edge GRE / IP-in-IP / GENEVE / VXLAN Anti-Spoofing & IPsec Auditor.

Evaluates perimeter firewalls and core routers for blocking unauthenticated
external GRE (proto 47), IP-in-IP (proto 4), 6in4 (proto 41) & VXLAN (UDP/4789)
injection (CVE-2020-10136 defense), IPsec ESP wrapping of WAN overlays, peer
allowlisting + uRPF anti-spoofing, Path-MTU/MSS clamping, and SIEM alerts.
Aligned with RFC 2827 (BCP 38), CERT VU#636397 & NIST SP 800-53 SC-7.
"""
from __future__ import annotations

from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

router = APIRouter()

COLS_TUNNEL_GUARD = [
    ("tunnel_edge_boundary", "Enterprise internet edge or WAN overlay tunnel boundary", "text"),
    ("router_fw_platform", "Platform (PAN-OS Edge, Cisco IOS-XE DMVPN, Arista VTEP, VyOS)", "text"),
    ("unauth_ext_encap_blocked", "Edge ACLs block unauthenticated external GRE (47), IPIP (4), 6in4 (41) & VXLAN (4789)", "bool"),
    ("wan_overlays_ipsec_wrapped", "All WAN GRE/DMVPN/GENEVE/VXLAN overlays wrapped inside IPsec IKEv2 ESP encryption", "bool"),
    ("strict_peer_allowlist_urpf", "Tunnel interfaces enforce explicit peer-IP allowlists and inner-packet uRPF anti-spoofing", "bool"),
    ("mtu_mss_clamping_validated", "Overlay interfaces enforce proper Path-MTU / TCP MSS clamping (no silent blackhole drops)", "bool"),
    ("encap_spoof_probes_siem", "Unauthorized GRE/IPIP/VXLAN injection attempts and tunnel flaps stream to SIEM", "bool"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("grade", "Posture grade (A-F)", "text"),
    ("findings", "Identified GRE / IPIP / VXLAN tunnel anti-spoofing & encryption findings", "text"),
]

_DEMO_TUNNEL = [
    {
        "tunnel_edge_boundary": "dc-edge-ipsec-wrapped-gre-blocked",
        "router_fw_platform": "PAN-OS + Cisco IOS-XE (External GRE/IPIP Blocked + IPsec-Wrapped DMVPN)",
        "unauth_ext_encap_blocked": True,
        "wan_overlays_ipsec_wrapped": True,
        "strict_peer_allowlist_urpf": True,
        "mtu_mss_clamping_validated": True,
        "encap_spoof_probes_siem": True,
    },
    {
        "tunnel_edge_boundary": "colo-exposed-cleartext-gre-vxlan",
        "router_fw_platform": "Exposed Edge Router (Open Proto 47/4 / Cleartext GRE / No uRPF)",
        "unauth_ext_encap_blocked": False,
        "wan_overlays_ipsec_wrapped": False,
        "strict_peer_allowlist_urpf": False,
        "mtu_mss_clamping_validated": False,
        "encap_spoof_probes_siem": False,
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


def audit_tunnel_gre_ipip_vxlan_guard(items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    rows = items if items else _DEMO_TUNNEL
    results: list[dict[str, Any]] = []
    critical = 0
    for item in rows:
        risk = 0
        notes: list[str] = []
        if not item.get("unauth_ext_encap_blocked", False):
            risk += 30
            notes.append("Open external GRE/IPIP/6in4/VXLAN enables spoofed packet injection into internal subnets")
        if not item.get("wan_overlays_ipsec_wrapped", False):
            risk += 25
            notes.append("Cleartext WAN GRE/VXLAN overlay exposes internal traffic to carrier interception")
        if not item.get("strict_peer_allowlist_urpf", False):
            risk += 20
            notes.append("Missing tunnel peer allowlists or uRPF permits forged inner-packet routing")
        if not item.get("mtu_mss_clamping_validated", False):
            risk += 15
            notes.append("Unclamped overlay MTU/MSS causes silent TLS/large-packet blackhole failures")
        if not item.get("encap_spoof_probes_siem", False):
            risk += 10
            notes.append("Unauthorized tunnel-protocol probes and overlay drops not alerting SIEM")
        risk = min(risk, 100)
        if risk >= 50:
            critical += 1
        results.append({
            "tunnel_edge_boundary": str(item.get("tunnel_edge_boundary", "unknown")),
            "router_fw_platform": str(item.get("router_fw_platform", "unknown")),
            "unauth_ext_encap_blocked": bool(item.get("unauth_ext_encap_blocked", False)),
            "wan_overlays_ipsec_wrapped": bool(item.get("wan_overlays_ipsec_wrapped", False)),
            "strict_peer_allowlist_urpf": bool(item.get("strict_peer_allowlist_urpf", False)),
            "mtu_mss_clamping_validated": bool(item.get("mtu_mss_clamping_validated", False)),
            "encap_spoof_probes_siem": bool(item.get("encap_spoof_probes_siem", False)),
            "risk_score": risk,
            "grade": _grade(risk),
            "findings": "; ".join(notes) if notes else "Compliant",
        })
    avg = round(sum(r["risk_score"] for r in results) / max(len(results), 1))
    return {
        "auditor": "fw_enterprise_gre_ipip_vxlan_tunnel_encapsulation_spoofing_mtu_auditor",
        "standards": ["RFC 2827 (BCP 38)", "CERT VU#636397 (Tunnel Injection)", "NIST SP 800-53 SC-7"],
        "total_boundaries": len(results),
        "critical_boundaries": critical,
        "average_risk_score": avg,
        "overall_grade": _grade(avg),
        "items": results,
    }


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Enterprise Edge GRE / IP-in-IP / GENEVE / VXLAN Anti-Spoofing & IPsec Audit",
        "",
        f"- **Overall Grade:** {report['overall_grade']} (Avg Risk: {report['average_risk_score']}/100)",
        f"- **Edge Boundaries Audited:** {report['total_boundaries']} ({report['critical_boundaries']} critical)",
        "",
        "| Edge Boundary | Platform | Ext Encap Blk | IPsec Wrap | Peer+uRPF | MTU/MSS | Grade | Findings |",
        "| --- | --- | :---: | :---: | :---: | :---: | :---: | --- |",
    ]
    for r in report["items"]:
        lines.append(
            f"| {r['tunnel_edge_boundary']} | {r['router_fw_platform']} | "
            f"{'Yes' if r['unauth_ext_encap_blocked'] else 'No'} | "
            f"{'Yes' if r['wan_overlays_ipsec_wrapped'] else 'No'} | "
            f"{'Yes' if r['strict_peer_allowlist_urpf'] else 'No'} | "
            f"{'Yes' if r['mtu_mss_clamping_validated'] else 'No'} | {r['grade']} | {r['findings']} |"
        )
    return "\n".join(lines) + "\n"


@router.post("/api/v1/network/tunnel-gre-ipip-vxlan-antispoof/audit")
async def api_audit_tunnel_guard(request: Request) -> dict[str, Any]:
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return audit_tunnel_gre_ipip_vxlan_guard(body.get("items"))


@router.post("/network/tunnel-gre-ipip-vxlan-antispoof.md", response_class=PlainTextResponse)
async def md_audit_tunnel_guard(request: Request) -> str:
    try:
        body = await request.json()
    except Exception:
        body = {}
    return render_markdown(audit_tunnel_gre_ipip_vxlan_guard(body.get("items")))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

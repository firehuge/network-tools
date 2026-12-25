"""Enterprise TCP MSS Clamping (RFC 6691) & Overlay Tunnel (IPsec/GRE/VXLAN) Path-MTU Blackhole Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_TCP_MSS_CLAMPING_RFC6691_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6691 (TCP Options and Maximum Segment Size MSS)', 'RFC 4459 (MTU and Fragmentation Issues with In-the-Network Tunneling)', 'RFC 4821 (Packetization Layer Path MTU Discovery PLPMTUD)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('tcp_mss_clamped_on_all_ipsec_gre_vxlan_tunnel_interfaces', 'TCP SYN/SYN-ACK MSS clamping is configured on every IPsec, GRE, VXLAN, and Geneve tunnel interface (e.g., <= 1360 IPv4 / <= 1340 IPv6)', 'CRITICAL', 25, 'Configure `ip tcp adjust-mss` / `set tcp-mss` on all overlay tunnel interfaces to stay below outer encapsulation overhead.'), ('df_bit_clear_or_pre_fragmentation_controlled_for_ipsec_encap', 'IPsec gateways enforce explicit pre-fragmentation or DF-bit policy so oversized packets do not silently drop or trigger inner-fragmentation storms', 'CRITICAL', 25, 'Configure deterministic IPsec DF-bit handling and pre-encapsulation fragmentation thresholds per RFC 4459.'), ('ipv6_tunnel_mtu_meets_rfc8200_1280_byte_minimum_floor', 'Every IPv6-carrying tunnel interface guarantees an effective inner MTU >= 1280 bytes in compliance with RFC 8200', 'HIGH', 20, 'Verify underlay MTU (e.g., jumbo >= 1600 in DC fabrics) so inner IPv6 tunnel MTU never drops below 1280 bytes.'), ('undersized_malicious_mss_values_below_536_rejected_at_edge', 'Perimeter firewalls reject or normalize abnormally tiny TCP SYN MSS values (< 536 bytes IPv4 / < 1220 IPv6) used in SACK-Panic / low-rate DoS attacks', 'HIGH', 15, 'Enable minimum TCP MSS floor enforcement on perimeter firewalls to block tiny-MSS CPU exhaustion attacks.'), ('tunnel_fragmentation_and_mtu_drop_counters_monitored_siem', 'Interface MTU-exceeded drops, IPsec fragmentation spikes, and tiny-MSS rejections stream telemetry to SIEM/NMS', 'MEDIUM', 15, 'Export tunnel fragmentation and ICMP Fragmentation-Needed counters to SIEM/NMS to catch Path-MTU blackholes early.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'sdwan-ipsec-edge-01', 'platform': 'panos-fortios-iosxe-junos-vyos-pfsense', 'cidr': '198.51.100.104/32', 'tcp_mss_clamped_on_all_ipsec_gre_vxlan_tunnel_interfaces': True, 'df_bit_clear_or_pre_fragmentation_controlled_for_ipsec_encap': True, 'ipv6_tunnel_mtu_meets_rfc8200_1280_byte_minimum_floor': True, 'undersized_malicious_mss_values_below_536_rejected_at_edge': True, 'tunnel_fragmentation_and_mtu_drop_counters_monitored_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for tcp-mss-clamping-rfc6691-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('tunnel_gateways') or data.get("items") or [_DEFAULT_ITEM]
    if not isinstance(raw_items, list) or not raw_items:
        raw_items = [_DEFAULT_ITEM]

    results: List[Dict[str, Any]] = []
    passing = 0
    total_score = 0

    for idx, entry in enumerate(raw_items):
        item = entry if isinstance(entry, dict) else {}
        name = str(item.get("name") or f"node-{idx + 1}")
        platform = str(item.get("platform") or _DEFAULT_ITEM["platform"])
        cidr = str(item.get("cidr") or _DEFAULT_ITEM["cidr"])

        score = 0
        failed: List[Dict[str, Any]] = []
        for key, label, severity, weight, remediation in _CHECKS:
            if bool(item.get(key, False)):
                score += weight
            else:
                failed.append(
                    {
                        "check": key,
                        "label": label,
                        "severity": severity,
                        "weight": weight,
                        "remediation": remediation,
                    }
                )

        compliant = score >= 85
        if compliant:
            passing += 1
        total_score += score
        results.append(
            {
                "name": name,
                "platform": platform,
                "cidr": cidr,
                "score": score,
                "compliant": compliant,
                "failed_controls": failed,
            }
        )

    count = len(results)
    avg = round(total_score / count, 2) if count else 0.0
    return {
        "status": "ok",
        "module": 'fw_enterprise_tcp_mss_clamping_overlay_mtu_rfc6691_fw_auditor',
        "title": 'Enterprise TCP MSS Clamping (RFC 6691) & Overlay Tunnel (IPsec/GRE/VXLAN) Path-MTU Blackhole Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/tcp-mss-clamping-rfc6691-sec/audit")
async def api_audit_fwv104b(request: Request) -> Dict[str, Any]:
    """Run Enterprise TCP MSS Clamping (RFC 6691) & Overlay Tunnel (IPsec/GRE/VXLAN) Path-MTU Blackhole Guard audit."""
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return evaluate_posture(body if isinstance(body, dict) else {})


def register(app: Any, T: Any = None) -> None:
    """Register router on FastAPI app."""
    app.include_router(router)

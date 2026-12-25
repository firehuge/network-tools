"""Enterprise ICMPv6 Path-MTU Discovery (PMTUD, RFC 8201) Packet-Too-Big (PTB) Spoofing & Blackhole Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_ICMPV6_PMTUD_RFC8201_PTB_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8201 (IPv6 Path MTU Discovery)', 'RFC 4890 (ICMPv6 Filtering)', 'RFC 8899 (DPLPMTUD)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('stateful_firewall_permits_verified_icmpv6_type2_ptb_per_rfc4890', 'Firewalls permit stateful ICMPv6 Type 2 (Packet Too Big) matched against active flow 5-tuples so IPv6 PMTUD works without blanket ICMPv6 exposure', 'CRITICAL', 25, 'Allow ICMPv6 Type 2 (PTB) only when embedded inner headers match an active stateful session per RFC 4890.'), ('forged_ptb_below_1280_min_mtu_dropped_and_clamped', 'Firewalls drop or clamp spoofed ICMPv6 PTB packets advertising an MTU below the RFC 8200 1280-byte IPv6 minimum to prevent fragmentation-exhaustion DoS', 'CRITICAL', 25, 'Reject spoofed ICMPv6 PTB messages claiming MTU < 1280 bytes and block atomic-fragment injection attacks.'), ('tcp_mss_clamping_enabled_on_ipsec_gre_and_pppoe_ipv6_tunnels', 'IPv6-over-IPsec, GRE, VXLAN, and WAN tunnels apply explicit TCP MSS clamping (<= 1220-1360 bytes) to eliminate silent PMTUD blackholes', 'HIGH', 20, 'Configure IPv6 TCP MSS clamping on all encapsulated WAN/VPN interfaces to prevent silent jumbo-packet blackholing.'), ('icmpv6_ptb_rate_limiting_and_embedded_seq_validation_enforced', 'Inbound ICMPv6 PTB messages are rate-limited and validated against TCP sequence numbers or UDP port pairs to block off-path MTU reduction attacks', 'HIGH', 15, 'Enable per-peer ICMPv6 PTB rate limiting and strict embedded-TCP sequence-window validation on edge firewalls.'), ('anomalous_ptb_floods_and_mss_blackhole_events_logged_to_siem', 'Sub-1280 PTB spoofing attempts and sustained ICMPv6 Type 2 floods export structured telemetry alerts to SIEM', 'MEDIUM', 15, 'Forward ICMPv6 PTB anomaly drops and MTU-clamp rate-limit hits into SIEM for IPv6 availability monitoring.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ipv6-pmtud-fw-01', 'platform': 'panos-fortios-junos-ipv6', 'cidr': '2001:db8:205::1/128', 'stateful_firewall_permits_verified_icmpv6_type2_ptb_per_rfc4890': True, 'forged_ptb_below_1280_min_mtu_dropped_and_clamped': True, 'tcp_mss_clamping_enabled_on_ipsec_gre_and_pppoe_ipv6_tunnels': True, 'icmpv6_ptb_rate_limiting_and_embedded_seq_validation_enforced': True, 'anomalous_ptb_floods_and_mss_blackhole_events_logged_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for icmpv6-pmtud-rfc8201-ptb-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipv6_gateways') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_icmpv6_pmtud_rfc8201_ptb_blackhole_fw_auditor',
        "title": 'Enterprise ICMPv6 Path-MTU Discovery (PMTUD, RFC 8201) Packet-Too-Big (PTB) Spoofing & Blackhole Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/icmpv6-pmtud-rfc8201-ptb-sec/audit")
async def api_audit_fwv97c(request: Request) -> Dict[str, Any]:
    """Run Enterprise ICMPv6 Path-MTU Discovery (PMTUD, RFC 8201) Packet-Too-Big (PTB) Spoofing & Blackhole Guard audit."""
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

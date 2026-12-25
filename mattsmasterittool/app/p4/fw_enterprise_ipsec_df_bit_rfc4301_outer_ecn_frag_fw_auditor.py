"""Enterprise IPsec Tunnel-Mode DF-Bit (RFC 4301) & Outer-Header ECN (RFC 6040) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPSEC_DF_BIT_RFC4301_ECN_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4301 Section 8.1 (Security Architecture for IP - Tunnel-Mode DF-Bit Handling)', 'RFC 6040 (Tunnelling of Explicit Congestion Notification - ECN Propagation)', 'RFC 4459 (MTU and Fragmentation Issues with In-the-Network Tunneling)', 'NIST SP 800-77 Rev. 1 (Guide to IPsec VPNs)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ipsec_tunnel_df_bit_policy_explicitly_set_and_pre_frag_enabled', 'IPsec VPN gateways explicitly configure tunnel DF-bit policy (`copy` with verified PMTUD or `clear` with pre-fragmentation) rather than inconsistent defaults that trigger silent VPN blackholes', 'CRITICAL', 25, 'Standardize IPsec tunnel DF-bit handling and enable `crypto ipsec fragmentation before-encryption` across all site-to-site VPNs.'), ('tunnel_mtu_and_tcp_mss_clamping_sized_for_esp_overhead', 'Tunnel interface MTU (<= 1380-1400 bytes) and TCP MSS clamping (<= 1340-1360 bytes) account for IPv4/IPv6 + ESP + NAT-T + AES-GCM overhead so outer ESP packets never fragment on WAN links', 'CRITICAL', 25, 'Set tunnel MTU <= 1400 bytes and TCP MSS clamping <= 1360 bytes on all IPsec VPN tunnel interfaces.'), ('rfc6040_outer_to_inner_ecn_propagation_or_sanitization_enforced', 'IPsec tunnel endpoints implement RFC 6040 normal-mode ECN propagation (or explicit sanitization on untrusted partner VPNs) preventing covert signaling or congestion blindness', 'HIGH', 20, 'Configure RFC 6040 ECN handling on IPsec tunnels and drop invalid outer/inner ECN combinations.'), ('outer_esp_fragment_reassembly_rate_limited_to_block_cpu_dos', 'Perimeter firewalls bound outer-ESP IP fragment reassembly buffers and drop tiny/overlapping outer fragments to prevent VPN gateway CPU DoS', 'HIGH', 15, 'Cap IPsec gateway outer-fragment reassembly queues and drop overlapping or tiny outer fragments.'), ('ipsec_post_encryption_frag_and_df_drop_counters_logged_siem', 'Post-encryption fragmentation counters, DF-bit drops, and ICMP Frag-Needed spikes on VPN tunnels stream telemetry to SIEM/NOC', 'MEDIUM', 15, 'Export IPsec tunnel DF-bit drop and outer-fragmentation counters into SIEM/NOC.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-ipsec-df-01', 'platform': 'panos-fortios-iosxe-junos-pfsense-vyos-strongswan', 'cidr': '198.51.100.252/32', 'ipsec_tunnel_df_bit_policy_explicitly_set_and_pre_frag_enabled': True, 'tunnel_mtu_and_tcp_mss_clamping_sized_for_esp_overhead': True, 'rfc6040_outer_to_inner_ecn_propagation_or_sanitization_enforced': True, 'outer_esp_fragment_reassembly_rate_limited_to_block_cpu_dos': True, 'ipsec_post_encryption_frag_and_df_drop_counters_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipsec-df-bit-rfc4301-ecn-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipsec_tunnels') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ipsec_df_bit_rfc4301_outer_ecn_frag_fw_auditor',
        "title": 'Enterprise IPsec Tunnel-Mode DF-Bit (RFC 4301) & Outer-Header ECN (RFC 6040) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipsec-df-bit-rfc4301-ecn-sec/audit")
async def api_audit_fwv115b(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPsec Tunnel-Mode DF-Bit (RFC 4301) & Outer-Header ECN (RFC 6040) Guard audit."""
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

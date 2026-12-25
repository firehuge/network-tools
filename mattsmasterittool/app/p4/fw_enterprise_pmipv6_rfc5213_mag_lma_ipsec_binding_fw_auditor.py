"""Enterprise Proxy Mobile IPv6 (RFC 5213) MAG-to-LMA IPsec Signaling & Proxy-Binding Spoof Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_PMIPV6_RFC5213_MAG_LMA_IPSEC_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5213 (PMIPv6)', 'RFC 5845 (GRE Key for PMIPv6)', 'RFC 4877 (MIPv6 IPsec)', 'NIST SP 800-53 SC-8']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('mag_lma_pbu_pba_signaling_protected_by_ikev2_ipsec_esp', 'All PMIPv6 Proxy Binding Update (PBU) and Acknowledgement (PBA) signaling between MAG and LMA mandates IKEv2 IPsec ESP (RFC 5213 Sec. 4)', 'CRITICAL', 25, 'Require IPsec ESP with AES-256-GCM and certificate auth on every MAG-to-LMA PBU/PBA control tunnel.'), ('ipv6_mobility_header_proto_135_blocked_at_untrusted_edges', 'Untrusted internet and access perimeter firewalls drop IPv6 Mobility Header (Next Header 135) from all non-MAG/LMA subnets', 'CRITICAL', 25, 'Deny IPv6 protocol 135 on untrusted zones so external attackers cannot forge mobile-node proxy binding redirects.'), ('pmipv6_data_tunnel_uses_rfc5845_gre_keys_and_ipsec', 'MAG-to-LMA bidirectional data tunnels isolate overlapping tenant traffic with RFC 5845 GRE keys and IPsec ESP encryption', 'HIGH', 20, 'Bind unique RFC 5845 downlink/uplink GRE keys per mobile session and encrypt MAG-LMA transit across untrusted backhaul.'), ('lma_timestamp_replay_window_and_mag_allowlist_enforced', 'Local Mobility Anchors (LMAs) enforce tight NTP/PTP timestamp replay windows and accept PBUs solely from statically authorized MAGs', 'HIGH', 15, 'Configure strict MAG peer allowlists and tight RFC 5213 Timestamp option replay tolerances on every LMA.'), ('pmipv6_pbu_auth_fail_and_binding_hijack_siem_alerts', 'Failed PBU IPsec verifications, timestamp replay rejections, and rapid MAG handoff anomalies stream alerts to central SIEM', 'MEDIUM', 15, 'Stream LMA/MAG authentication drops and unexpected session-hijack handoffs to SIEM for wireless/5G mobility security.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-lma-pmipv6-01', 'platform': 'iosxe-asr-5g-pmipv6', 'cidr': '203.0.113.252/32', 'mag_lma_pbu_pba_signaling_protected_by_ikev2_ipsec_esp': True, 'ipv6_mobility_header_proto_135_blocked_at_untrusted_edges': True, 'pmipv6_data_tunnel_uses_rfc5845_gre_keys_and_ipsec': True, 'lma_timestamp_replay_window_and_mag_allowlist_enforced': True, 'pmipv6_pbu_auth_fail_and_binding_hijack_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for pmipv6-rfc5213-mag-lma-ipsec-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("mobility_gateways") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_pmipv6_rfc5213_mag_lma_ipsec_binding_fw_auditor",
        "title": "Enterprise Proxy Mobile IPv6 (RFC 5213) MAG-to-LMA IPsec Signaling & Proxy-Binding Spoof Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/pmipv6-rfc5213-mag-lma-ipsec-sec/audit")
async def api_audit_fwv94d(request: Request) -> Dict[str, Any]:
    """Run Enterprise Proxy Mobile IPv6 (RFC 5213) MAG-to-LMA IPsec Signaling & Proxy-Binding Spoof Guard audit."""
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

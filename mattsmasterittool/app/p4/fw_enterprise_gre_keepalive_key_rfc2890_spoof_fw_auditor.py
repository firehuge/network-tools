"""Enterprise GRE Key (RFC 2890), Keepalive Spoof-Protection & Tunnel-Endpoint Isolation Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_GRE_KEEPALIVE_KEY_RFC2890_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 2890 (Key and Sequence Number Extensions to GRE)', 'RFC 2784 (Generic Routing Encapsulation GRE)', 'RFC 7676 (IPv6 Support for Generic Routing Encapsulation)', 'NIST SP 800-53 SC-8']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('all_untrusted_wan_gre_tunnels_wrapped_in_ipsec_transport_mode', 'Every GRE tunnel traversing untrusted WAN or Internet links is protected by IPsec ESP (`tunnel protection ipsec profile`) with zero cleartext WAN GRE', 'CRITICAL', 25, 'Bind an IKEv2/IPsec ESP protection profile to every WAN/Internet-facing GRE tunnel interface.'), ('ingress_acl_restricts_ip_proto_47_to_exact_peer_endpoints', 'Underlay ingress ACLs permit IP Protocol 47 (GRE) strictly between explicitly authorized tunnel source/destination loopback IPs', 'CRITICAL', 25, 'Apply underlay ingress ACLs dropping all IP Protocol 47 packets except from authorized GRE tunnel peer addresses.'), ('gre_key_rfc2890_and_keepalive_anti_spoof_validated', 'GRE tunnels enforce RFC 2890 tunnel keys (`tunnel key`) and avoid exposing unauthenticated GRE keepalive reflection to untrusted senders', 'HIGH', 20, 'Configure RFC 2890 GRE tunnel keys and replace unauthenticated GRE keepalives with authenticated BFD inside the IPsec-protected tunnel.'), ('gre_recursive_routing_loop_and_ttl_propagation_guarded', 'Tunnel destination prefixes are excluded from being learned over the GRE tunnel itself, preventing recursive-routing flaps and tunnel storms', 'HIGH', 15, 'Isolate GRE underlay routes in a front-door VRF (FVRF) or explicit route-filter so tunnel endpoints never recurse through the tunnel.'), ('unauthorized_proto47_drops_and_tunnel_flaps_logged_siem', 'Dropped unauthorized IP Protocol 47 packets, GRE key mismatches, and recursive-routing flaps stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Log underlay Protocol-47 ACL drops and GRE tunnel state-flap telemetry into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-gre-ipsec-01', 'platform': 'iosxe-xr-junos-panos-fortios-vyos', 'cidr': '192.0.2.164/32', 'all_untrusted_wan_gre_tunnels_wrapped_in_ipsec_transport_mode': True, 'ingress_acl_restricts_ip_proto_47_to_exact_peer_endpoints': True, 'gre_key_rfc2890_and_keepalive_anti_spoof_validated': True, 'gre_recursive_routing_loop_and_ttl_propagation_guarded': True, 'unauthorized_proto47_drops_and_tunnel_flaps_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for gre-keepalive-key-rfc2890-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('gre_gateways') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_gre_keepalive_key_rfc2890_spoof_fw_auditor',
        "title": 'Enterprise GRE Key (RFC 2890), Keepalive Spoof-Protection & Tunnel-Endpoint Isolation Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/gre-keepalive-key-rfc2890-sec/audit")
async def api_audit_fwv106d(request: Request) -> Dict[str, Any]:
    """Run Enterprise GRE Key (RFC 2890), Keepalive Spoof-Protection & Tunnel-Endpoint Isolation Guard audit."""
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

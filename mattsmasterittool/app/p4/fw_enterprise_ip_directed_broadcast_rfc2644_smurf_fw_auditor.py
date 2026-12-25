"""Enterprise IP Directed-Broadcast (RFC 2644), Smurf/Fraggle Amplification & WoL Isolation Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IP_DIRECTED_BROADCAST_RFC2644_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 2644 (Changing the Default for Directed Broadcasts in Routers)', 'BCP 34 (Directed Broadcast Smurf/Fraggle Mitigation)', 'RFC 1812 (Requirements for IP Version 4 Routers)', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('no_ip_directed_broadcast_enforced_on_all_l3_interfaces', 'All L3 routed interfaces and SVIs enforce `no ip directed-broadcast` (RFC 2644) by default to eliminate Smurf/Fraggle subnet amplification', 'CRITICAL', 25, 'Verify `no ip directed-broadcast` on every L3 interface and SVI across campus, branch, and data center routers.'), ('wol_exceptions_strictly_acl_restricted_to_mgmt_server_udp9', 'Any justified Wake-on-LAN (WoL) directed-broadcast exception is locked with an explicit ACL permitting only authorized management-server IPs on UDP 7/9', 'CRITICAL', 25, 'Attach a strict source-IP + UDP/9 ACL to any SVI requiring Wake-on-LAN directed broadcasts, or migrate to local subnet WoL relays.'), ('icmp_echo_and_udp_echo_chargen_to_broadcast_dropped_at_edge', 'Perimeter firewalls drop inbound ICMP echo and UDP echo/chargen/discard traffic addressed to network or subnet broadcast addresses', 'HIGH', 20, 'Block inbound packets destined to subnet/all-ones broadcast addresses (`255.255.255.255`) at all untrusted perimeter interfaces.'), ('smurf_ingress_reverse_path_and_icmp_broadcast_rate_capped', 'Ingress interfaces combine broadcast-destination filtering with ICMP rate-limiting so spoofed amplification probes cannot saturate links', 'HIGH', 15, 'Pair broadcast-destination drops with ingress uRPF and CoPP ICMP echo rate limits on edge routers.'), ('directed_broadcast_acl_hits_and_amplification_probes_logged_siem', 'Dropped directed-broadcast packets and unauthorized WoL source attempts stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Log directed-broadcast ACL drops and export amplification probe telemetry into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-core-svi-01', 'platform': 'iosxe-nxos-arista-junos-panos-fortios', 'cidr': '192.0.2.161/32', 'no_ip_directed_broadcast_enforced_on_all_l3_interfaces': True, 'wol_exceptions_strictly_acl_restricted_to_mgmt_server_udp9': True, 'icmp_echo_and_udp_echo_chargen_to_broadcast_dropped_at_edge': True, 'smurf_ingress_reverse_path_and_icmp_broadcast_rate_capped': True, 'directed_broadcast_acl_hits_and_amplification_probes_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ip-directed-broadcast-rfc2644-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('l3_gateways') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ip_directed_broadcast_rfc2644_smurf_fw_auditor',
        "title": 'Enterprise IP Directed-Broadcast (RFC 2644), Smurf/Fraggle Amplification & WoL Isolation Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ip-directed-broadcast-rfc2644-sec/audit")
async def api_audit_fwv106a(request: Request) -> Dict[str, Any]:
    """Run Enterprise IP Directed-Broadcast (RFC 2644), Smurf/Fraggle Amplification & WoL Isolation Guard audit."""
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

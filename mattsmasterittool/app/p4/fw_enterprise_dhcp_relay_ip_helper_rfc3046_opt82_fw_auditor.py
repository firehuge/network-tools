"""Enterprise DHCPv4/v6 Relay-Agent (IP-Helper, RFC 3046 / RFC 8415) Unicast-Spoof, Option-82/18/37 & Rogue-Server Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DHCP_RELAY_IP_HELPER_RFC3046_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 3046 (DHCP Relay Agent Option 82)', 'RFC 8415 (DHCPv6 Relay-Agent Option 18/37)', 'RFC 5107 (DHCP Server Identifier Override)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ip_helper_targets_restricted_to_authorized_ddi_servers_only', 'All SVI/L3 `ip helper-address` and `ipv6 dhcp relay destination` entries point exclusively to authorized HA DDI/DHCP servers (zero broadcast or retired-server helpers)', 'CRITICAL', 25, 'Audit every L3 interface helper list and remove unauthorized, broadcast, or decommissioned DHCP relay destinations.'), ('untrusted_option82_and_dhcpv6_opt18_37_stripped_or_replaced', 'DHCP relay agents enforce `ip dhcp relay information policy replace/drop` so untrusted hosts cannot forge Option-82 Circuit-ID/Remote-ID or DHCPv6 Option 18/37 tags', 'CRITICAL', 25, 'Configure `ip dhcp relay information check` and `policy drop` (or `replace`) on all untrusted access SVIs.'), ('udp_forward_protocol_limited_strictly_to_bootps_udp67_only', 'Cisco/L3 `ip helper-address` disables default non-DHCP UDP broadcast forwarding (TFTP 69, NetBIOS 137/138, TACACS 49, Time 37) via `no ip forward-protocol udp`', 'HIGH', 20, 'Disable unnecessary `ip forward-protocol udp` ports (NetBIOS, TFTP, DNS, Time) so IP-Helper relays only DHCP UDP 67/68.'), ('giaddr_source_validation_and_relay_rate_limiting_enforced', 'Relay agents validate GIADDR against local subnet ranges and enforce per-SVI DHCP relay rate limits to block DHCP-starvation CPU punts', 'HIGH', 15, 'Enable GIADDR validation and per-interface DHCP relay packet rate-limiting on all distribution/core gateways.'), ('rogue_option82_drops_and_relay_rate_breaches_streamed_to_siem', 'Spoofed Option-82 drops, unauthorized GIADDR rejections, and DHCP-relay rate-limit violations stream alerts to SIEM', 'MEDIUM', 15, 'Export DHCP relay option-check failures and rate-limit drops into SIEM for rogue-host and starvation detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-dist-dhcp-relay-01', 'platform': 'iosxe-nxos-arista-junos-relay', 'cidr': '192.0.2.214/32', 'ip_helper_targets_restricted_to_authorized_ddi_servers_only': True, 'untrusted_option82_and_dhcpv6_opt18_37_stripped_or_replaced': True, 'udp_forward_protocol_limited_strictly_to_bootps_udp67_only': True, 'giaddr_source_validation_and_relay_rate_limiting_enforced': True, 'rogue_option82_drops_and_relay_rate_breaches_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dhcp-relay-ip-helper-rfc3046-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('dhcp_relays') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_dhcp_relay_ip_helper_rfc3046_opt82_fw_auditor',
        "title": 'Enterprise DHCPv4/v6 Relay-Agent (IP-Helper, RFC 3046 / RFC 8415) Unicast-Spoof, Option-82/18/37 & Rogue-Server Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dhcp-relay-ip-helper-rfc3046-sec/audit")
async def api_audit_fwv102a(request: Request) -> Dict[str, Any]:
    """Run Enterprise DHCPv4/v6 Relay-Agent (IP-Helper, RFC 3046 / RFC 8415) Unicast-Spoof, Option-82/18/37 & Rogue-Server Guard audit."""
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

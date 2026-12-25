"""Enterprise IPv6 RA A/M/O Flag Consistency (RFC 4861 / RFC 8415) SLAAC-vs-DHCPv6 Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPV6_RA_AMO_SLAAC_DHCPV6_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4861 (Neighbor Discovery for IP version 6 - RA M/O & PIO A/L Flags)', 'RFC 8415 (Dynamic Host Configuration Protocol for IPv6 - DHCPv6)', 'RFC 8106 (IPv6 Router Advertisement Options for DNS Configuration - RDNSS/DNSSL)', 'NIST SP 800-53 CM-6 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ra_m_o_and_pio_a_flags_match_documented_slaac_or_dhcpv6_intent', "Every IPv6 VLAN's Router Advertisement `M` (Managed), `O` (Other), and Prefix-Information `A` (Autonomous) flags strictly match its addressing design (no accidental `A=1` SLAAC leak on DHCPv6-only subnets)", 'CRITICAL', 25, "Audit and align IPv6 RA `M`/`O` and PIO `A` flags on every SVI/subinterface with the VLAN's intended SLAAC or DHCPv6 policy."), ('hsrp_vrrp_redundant_gateways_advertise_identical_ra_flags_and_rdnss', 'Redundant FHRP/VRRP/HSRP IPv6 gateways on the same VLAN advertise identical `A`/`M`/`O` flags, prefix lifetimes, and `RDNSS` (`RFC 8106`) resolvers to prevent client OS oscillation', 'CRITICAL', 25, 'Synchronize IPv6 RA `A`/`M`/`O` flags, lifetimes, and `RDNSS` options across all redundant gateways on each VLAN.'), ('ra_rdnss_and_dhcpv6_dns_options_point_solely_to_enterprise_resolvers', 'Both `RFC 8106` `RDNSS` and DHCPv6 DNS options advertise exclusively authorized internal Protective DNS IPv6 resolvers (never public/ISP resolvers)', 'HIGH', 20, 'Ensure IPv6 `RDNSS` and DHCPv6 Option 23 advertise only authorized internal Protective DNS servers.'), ('deprecated_prefixes_gracefully_aged_with_zero_preferred_lifetime', 'Renumbered IPv6 prefixes advertise `preferred-lifetime 0` before removal rather than abrupt deletion so active client sessions do not black-hole', 'HIGH', 15, 'Follow graceful IPv6 renumbering by advertising `preferred-lifetime 0` before withdrawing old prefixes.'), ('ra_flag_drift_and_inconsistent_gateway_advertisements_logged_siem', 'RA-Guard violations and mismatched `A`/`M`/`O` flags detected across redundant IPv6 gateways stream drift alerts to SIEM/NOC', 'MEDIUM', 15, 'Monitor IPv6 RA flag consistency across redundant gateways and alert SIEM on drift.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-ipv6-ra-01', 'platform': 'iosxe-nxos-junos-arista-panos-fortios-pfsense-vyos', 'cidr': '2001:db8:303::/48', 'ra_m_o_and_pio_a_flags_match_documented_slaac_or_dhcpv6_intent': True, 'hsrp_vrrp_redundant_gateways_advertise_identical_ra_flags_and_rdnss': True, 'ra_rdnss_and_dhcpv6_dns_options_point_solely_to_enterprise_resolvers': True, 'deprecated_prefixes_gracefully_aged_with_zero_preferred_lifetime': True, 'ra_flag_drift_and_inconsistent_gateway_advertisements_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipv6-ra-amo-slaac-dhcpv6-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipv6_router_vlans') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ipv6_ra_amo_flags_rfc4861_slaac_dhcpv6_drift_fw_auditor',
        "title": 'Enterprise IPv6 RA A/M/O Flag Consistency (RFC 4861 / RFC 8415) SLAAC-vs-DHCPv6 Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipv6-ra-amo-slaac-dhcpv6-sec/audit")
async def api_audit_fwv120c(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv6 RA A/M/O Flag Consistency (RFC 4861 / RFC 8415) SLAAC-vs-DHCPv6 Guard audit."""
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

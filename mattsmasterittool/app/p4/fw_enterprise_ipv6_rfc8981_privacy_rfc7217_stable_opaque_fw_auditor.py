"""Enterprise IPv6 Privacy Extensions (RFC 8981) vs. Stable-Opaque (RFC 7217) Firewall Attribution Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPV6_RFC8981_RFC7217_ATTR_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8981 (Temporary Address Extensions for Stateless Address Autoconfiguration in IPv6)', 'RFC 7217 (A Method for Generating Semantically Opaque Interface Identifiers with IPv6 SLAAC)', 'RFC 8064 (Recommendation on Stable IPv6 Interface Identifiers - No EUI-64 MAC Leak)', 'NIST SP 800-53 AU-3 / SI-4']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('eui64_mac_embedded_ipv6_iids_replaced_with_rfc7217_stable_opaque', 'Managed enterprise endpoints and servers use `RFC 7217` / `RFC 8064` semantically opaque stable IIDs (never legacy MAC-derived EUI-64 IIDs that leak hardware vendor/serial across networks)', 'CRITICAL', 25, 'Enforce `RFC 7217` stable-opaque IPv6 IIDs on managed endpoints and disable legacy EUI-64 MAC-embedded addressing.'), ('ipv6_host_attribution_correlated_via_dhcpv6_nac_or_ndp_snoop_siem', 'Firewalls and SIEM correlate ephemeral `RFC 8981` temporary IPv6 addresses to authenticated user/device identities via 802.1X NAC, DHCPv6 leases, or switch IPv6 Neighbor-Table (`NDP`) telemetry', 'CRITICAL', 25, 'Integrate 802.1X NAC / DHCPv6 / switch NDP-binding logs into firewall User-ID and SIEM for `RFC 8981` IPv6 attribution.'), ('server_and_dmz_vlans_disable_ephemeral_rfc8981_rotation', 'Data-center server, DMZ, and management IPv6 subnets disable ephemeral `RFC 8981` temporary address rotation so firewall allowlists and TLS/DNS records stay deterministic', 'HIGH', 20, 'Disable `RFC 8981` temporary address rotation (`use_tempaddr=0`) on server, DMZ, and management VLANs.'), ('per_port_ipv6_address_binding_cap_prevents_tempaddr_table_exhaustion', 'Access switches enforce per-port IPv6 NDP/SAVI binding limits (`<= 8-16` addresses/port) so rapid `RFC 8981` address churn cannot exhaust router neighbor caches', 'HIGH', 15, 'Configure per-port IPv6 neighbor-binding caps on access switches and L3 gateways.'), ('unattributed_ipv6_egress_and_ndp_churn_alerts_streamed_siem', 'Unattributed IPv6 egress flows lacking NAC/User-ID mapping and abnormal per-port NDP address-churn bursts trigger SIEM alerts', 'MEDIUM', 15, 'Alert SOC in SIEM on unattributed IPv6 flows and per-port NDP binding exhaustion.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-ipv6-attr-01', 'platform': 'panos-fortios-iosxe-junos-aruba-ise-windows-linux', 'cidr': '2001:db8:274::/48', 'eui64_mac_embedded_ipv6_iids_replaced_with_rfc7217_stable_opaque': True, 'ipv6_host_attribution_correlated_via_dhcpv6_nac_or_ndp_snoop_siem': True, 'server_and_dmz_vlans_disable_ephemeral_rfc8981_rotation': True, 'per_port_ipv6_address_binding_cap_prevents_tempaddr_table_exhaustion': True, 'unattributed_ipv6_egress_and_ndp_churn_alerts_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipv6-rfc8981-rfc7217-attr-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipv6_access_zones') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ipv6_rfc8981_privacy_rfc7217_stable_opaque_fw_auditor',
        "title": 'Enterprise IPv6 Privacy Extensions (RFC 8981) vs. Stable-Opaque (RFC 7217) Firewall Attribution Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipv6-rfc8981-rfc7217-attr-sec/audit")
async def api_audit_fwv117d(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv6 Privacy Extensions (RFC 8981) vs. Stable-Opaque (RFC 7217) Firewall Attribution Guard audit."""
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

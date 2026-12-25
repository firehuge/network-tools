"""Enterprise DHCPv4/v6 Lease-Query (RFC 4388 / RFC 5007) Access Control & Rogue-NAK Spoof Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DHCP_LEASEQUERY_RFC4388_5007_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4388 (Dynamic Host Configuration Protocol DHCPv4 Leasequery)', 'RFC 5007 (DHCPv6 Leasequery)', 'RFC 7653 (DHCPv4 Active Leasequery)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('dhcp_leasequery_restricted_to_authorized_relay_and_nac_ips', 'DHCPv4 (RFC 4388) and DHCPv6 (RFC 5007) Lease-Query messages are accepted exclusively from allowlisted relay agents, CMTS/BNGs, and NAC appliances', 'CRITICAL', 25, 'Configure strict source-IP ACLs on DDI/DHCP servers so only authorized relays and NAC/IPAM collectors can issue LEASEQUERY requests.'), ('untrusted_access_ports_block_rogue_dhcp_nak_and_offer', 'Access switches drop server-to-client DHCP OFFER, ACK, and NAK packets on all untrusted user ports to block rogue-NAK session-teardown DoS', 'CRITICAL', 25, 'Enforce DHCP snooping untrusted-port defaults on all user-facing switch ports so endpoints cannot inject forged DHCPNAK frames.'), ('dhcp_failover_peer_channel_authenticated_and_isolated', 'HA DHCP failover peering channels use HMAC-SHA256 authentication (or TLS/mTLS on Kea/Infoblox) inside a dedicated management VRF', 'HIGH', 20, 'Enable authenticated failover communication and isolate DHCP HA sync traffic onto a dedicated management/DDI segment.'), ('dhcp_scope_utilization_and_lease_exhaustion_quotas_guarded', 'DHCP scopes enforce per-circuit/Option-82 lease caps and alert before pool utilization crosses 80% to stop lease-starvation outages', 'HIGH', 15, 'Configure per-MAC/Option-82 lease limits and 80%/90% pool-exhaustion telemetry thresholds on all DHCP scopes.'), ('unauthorized_leasequery_and_rogue_nak_drops_streamed_siem', 'Rejected Lease-Query attempts, rogue DHCPNAK drops, and sudden lease-churn bursts stream alerts to SIEM', 'MEDIUM', 15, 'Export DHCP server Lease-Query rejections and switch DHCP-snooping drop logs to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-ddi-dhcp-01', 'platform': 'infoblox-kea-isc-windows-iosxe-junos', 'cidr': '198.51.100.181/32', 'dhcp_leasequery_restricted_to_authorized_relay_and_nac_ips': True, 'untrusted_access_ports_block_rogue_dhcp_nak_and_offer': True, 'dhcp_failover_peer_channel_authenticated_and_isolated': True, 'dhcp_scope_utilization_and_lease_exhaustion_quotas_guarded': True, 'unauthorized_leasequery_and_rogue_nak_drops_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dhcp-leasequery-rfc4388-5007-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ddi_dhcp_servers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_dhcp_leasequery_rfc4388_5007_nak_fw_auditor',
        "title": 'Enterprise DHCPv4/v6 Lease-Query (RFC 4388 / RFC 5007) Access Control & Rogue-NAK Spoof Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dhcp-leasequery-rfc4388-5007-sec/audit")
async def api_audit_fwv108b(request: Request) -> Dict[str, Any]:
    """Run Enterprise DHCPv4/v6 Lease-Query (RFC 4388 / RFC 5007) Access Control & Rogue-NAK Spoof Guard audit."""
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

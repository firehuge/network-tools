"""Enterprise Proxy-ARP (RFC 1027) Disablement & Gratuitous-ARP (GARP) Flood / Cache-Poisoning Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_PROXY_ARP_RFC1027_GARP_POISON_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 1027 (Proxy ARP)', 'RFC 5227 (IPv4 Address Conflict / GARP)', 'CIS Network Device L2/L3 Hardening', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('proxy_arp_and_local_proxy_arp_disabled_on_all_routed_svis', 'RFC 1027 Proxy-ARP and Local-Proxy-ARP are disabled on routed SVIs and firewall interfaces unless explicitly required for NAT VIP ownership', 'CRITICAL', 25, 'Configure `no ip proxy-arp` on all campus/DC SVIs and restrict firewall proxy-ARP strictly to explicitly mapped NAT VIP addresses.'), ('unsolicited_garp_cache_overwrite_restricted_on_gateway_interfaces', 'Gateways ignore unsolicited Gratuitous-ARP (GARP) updates from untrusted access ports and require DAI/DHCP-snooping binding validation', 'CRITICAL', 25, 'Disable blind GARP learning on untrusted L3 interfaces and pair with Dynamic ARP Inspection (DAI) on access switches.'), ('arp_table_rate_limits_and_incomplete_entry_caps_enforced', 'Per-interface ARP packet rate limits and incomplete-ARP cache caps prevent ARP-table memory exhaustion and CPU punt storms', 'HIGH', 20, 'Enforce per-port ARP rate policing (e.g., 15-30 pps on access ports) and cap unresolved ARP entries per VRF.'), ('static_arp_entries_pin_critical_default_gateways_and_ha_peers', 'Critical infrastructure links (firewall-to-core uplinks, HA sync peers, out-of-band gateways) use static ARP bindings or strict L2 isolation', 'HIGH', 15, 'Pin static ARP entries or enforce strict DAI trust boundaries on critical firewall-to-router transit subnets.'), ('duplicate_ip_garp_conflicts_and_arp_drops_streamed_to_siem', 'Duplicate-IP GARP conflict events, ARP rate-limit violations, and proxy-ARP anomalies stream alerts to SIEM', 'MEDIUM', 15, 'Forward ARP conflict traps and DAI/GARP drop logs into SIEM for rapid L2 MITM detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'campus-core-svi-arp-guard-01', 'platform': 'iosxe-nxos-arista-panos-arp', 'cidr': '203.0.113.232/32', 'proxy_arp_and_local_proxy_arp_disabled_on_all_routed_svis': True, 'unsolicited_garp_cache_overwrite_restricted_on_gateway_interfaces': True, 'arp_table_rate_limits_and_incomplete_entry_caps_enforced': True, 'static_arp_entries_pin_critical_default_gateways_and_ha_peers': True, 'duplicate_ip_garp_conflicts_and_arp_drops_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for proxy-arp-rfc1027-garp-poison-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('routed_vlans') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_proxy_arp_rfc1027_garp_poison_guard_fw_auditor',
        "title": 'Enterprise Proxy-ARP (RFC 1027) Disablement & Gratuitous-ARP (GARP) Flood / Cache-Poisoning Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/proxy-arp-rfc1027-garp-poison-sec/audit")
async def api_audit_fwv98c(request: Request) -> Dict[str, Any]:
    """Run Enterprise Proxy-ARP (RFC 1027) Disablement & Gratuitous-ARP (GARP) Flood / Cache-Poisoning Guard audit."""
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

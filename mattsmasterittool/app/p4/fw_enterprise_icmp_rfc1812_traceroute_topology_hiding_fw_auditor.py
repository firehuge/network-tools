"""Enterprise ICMPv4/ICMPv6 Time-Exceeded (RFC 1812 / RFC 4443) & Traceroute Topology-Hiding Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_ICMP_RFC1812_TRACEROUTE_HIDING_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 1812 (Requirements for IP Version 4 Routers - ICMP Rate Limiting)', 'RFC 4443 (Internet Control Message Protocol ICMPv6 - Error Rate Limiting)', 'RFC 4890 (Recommendations for Filtering ICMPv6 Messages in Firewalls)', 'NIST SP 800-53 SC-7 / SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('internal_transit_hop_ips_hidden_from_external_traceroute_probes', 'Perimeter firewalls and DMZ routers prevent external TTL-expiry probes from leaking internal RFC 1918 / ULA hop addresses (`no ip unreachables` on untrusted or TTL-decrement disabled where appropriate)', 'CRITICAL', 25, 'Configure perimeter firewalls to hide internal transit hop IPs from untrusted external traceroute probes.'), ('icmp_time_exceeded_and_unreachable_generation_strictly_rate_limited', 'Edge routers enforce hardware/CoPP rate limits on ICMPv4/ICMPv6 `Time Exceeded` and `Destination Unreachable` generation (RFC 1812 / RFC 4443) preventing CPU exhaustion', 'CRITICAL', 25, 'Enable strict ICMP error-generation rate limits (`ip icmp rate-limit unreachable`) and CoPP caps on all edge routers.'), ('pmtud_icmp_frag_needed_and_v6_ptb_preserved_while_hiding_hops', 'ICMPv4 Type 3 Code 4 (`Fragmentation Needed`) and ICMPv6 Type 2 (`Packet Too Big`) remain permitted so Path-MTU Discovery never blackholes while hiding internal topology', 'HIGH', 20, 'Explicitly permit ICMPv4 `3/4` and ICMPv6 `Type 2` (`PTB`) while filtering/rate-limiting untrusted traceroute probes.'), ('udp_33434_33534_and_tcp_syn_ttl1_recon_sweeps_throttled_at_edge', 'Zone-protection profiles throttle high-rate UDP `33434-33534` and `TTL=1` TCP/ICMP external reconnaissance sweeps', 'HIGH', 15, 'Enable firewall zone-protection reconnaissance throttling for external UDP/TCP traceroute sweeps.'), ('icmp_error_rate_limit_hits_and_external_trace_sweeps_logged_siem', 'ICMP error rate-limit drops and external topology-mapping sweep alerts stream telemetry to SIEM/SOC', 'MEDIUM', 15, 'Forward ICMP rate-limiter drops and firewall recon-sweep alerts into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-fw-trace-01', 'platform': 'panos-fortios-f5-iosxe-junos-pfsense-vyos', 'cidr': '198.51.100.242/32', 'internal_transit_hop_ips_hidden_from_external_traceroute_probes': True, 'icmp_time_exceeded_and_unreachable_generation_strictly_rate_limited': True, 'pmtud_icmp_frag_needed_and_v6_ptb_preserved_while_hiding_hops': True, 'udp_33434_33534_and_tcp_syn_ttl1_recon_sweeps_throttled_at_edge': True, 'icmp_error_rate_limit_hits_and_external_trace_sweeps_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for icmp-rfc1812-traceroute-hiding-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('perimeter_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_icmp_rfc1812_traceroute_topology_hiding_fw_auditor',
        "title": 'Enterprise ICMPv4/ICMPv6 Time-Exceeded (RFC 1812 / RFC 4443) & Traceroute Topology-Hiding Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/icmp-rfc1812-traceroute-hiding-sec/audit")
async def api_audit_fwv114b(request: Request) -> Dict[str, Any]:
    """Run Enterprise ICMPv4/ICMPv6 Time-Exceeded (RFC 1812 / RFC 4443) & Traceroute Topology-Hiding Guard audit."""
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

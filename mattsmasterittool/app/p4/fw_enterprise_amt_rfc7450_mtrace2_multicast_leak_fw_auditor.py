"""Enterprise AMT (RFC 7450) Automatic Multicast Tunneling & Mtrace2 (RFC 8487) Topology-Leakage Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_AMT_RFC7450_MTRACE2_MULTICAST_LEAK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 7450 (AMT)', 'RFC 8487 (Mtrace2)', 'NIST SP 800-53 SC-7', 'NIST SP 800-53 SC-5']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('udp_2268_amt_relay_blocked_at_untrusted_perimeter', 'Internet and untrusted WAN perimeter firewalls deny UDP port 2268 (AMT) and block unauthorized AMT anycast relay discovery', 'CRITICAL', 25, 'Block UDP/2268 on untrusted perimeter zones unless an explicit authenticated/allowlisted AMT relay service is operated.'), ('mtrace2_udp_33434_and_igmp_mtrace_restricted_to_noc', 'Mtrace2 (RFC 8487) and legacy IGMP Mtrace queries are restricted exclusively to internal NOC/OAM subnets to stop multicast topology leaks', 'CRITICAL', 25, 'Filter Mtrace2 and IGMP type 0x1F/0x1E packets from all untrusted zones so attackers cannot map internal RP/RPF trees.'), ('amt_gateway_ssm_group_allowlist_and_nonce_enforced', 'Authorized AMT relays enforce strict (S,G) SSM group allowlists, cryptographic 32-bit MAC/nonce validation, and per-gateway tunnel caps', 'HIGH', 20, 'Pin AMT relays to approved SSM (S,G) channels with strict per-client bandwidth and state-table limits.'), ('multicast_boundary_ttl_threshold_and_admin_scope_active', 'Border routers enforce RFC 2365 administratively-scoped multicast boundaries (239.0.0.0/8, ff08::/16) blocking internal stream exfiltration', 'HIGH', 15, 'Apply ip multicast boundary and ipv6 multicast boundary ACLs at all WAN/cloud edge interfaces.'), ('amt_relay_abuse_and_mtrace_probe_siem_alerts', 'Unauthorized UDP/2268 AMT relay probes and blocked external Mtrace2 queries stream alerts to central SIEM', 'MEDIUM', 15, 'Log denied AMT and Mtrace2 packets into SIEM to detect multicast amplification or internal topology reconnaissance.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'wan-mcast-amt-gw-01', 'platform': 'iosxr-junos-eos-mcast', 'cidr': '198.51.100.240/32', 'udp_2268_amt_relay_blocked_at_untrusted_perimeter': True, 'mtrace2_udp_33434_and_igmp_mtrace_restricted_to_noc': True, 'amt_gateway_ssm_group_allowlist_and_nonce_enforced': True, 'multicast_boundary_ttl_threshold_and_admin_scope_active': True, 'amt_relay_abuse_and_mtrace_probe_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for amt-rfc7450-mtrace2-multicast-leak-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("multicast_gateways") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_amt_rfc7450_mtrace2_multicast_leak_fw_auditor",
        "title": "Enterprise AMT (RFC 7450) Automatic Multicast Tunneling & Mtrace2 (RFC 8487) Topology-Leakage Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/amt-rfc7450-mtrace2-multicast-leak-sec/audit")
async def api_audit_fwv92b(request: Request) -> Dict[str, Any]:
    """Run Enterprise AMT (RFC 7450) Automatic Multicast Tunneling & Mtrace2 (RFC 8487) Topology-Leakage Guard audit."""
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

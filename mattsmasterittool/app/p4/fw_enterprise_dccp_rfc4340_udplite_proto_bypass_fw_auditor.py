"""Enterprise DCCP (RFC 4340 / IP Proto 33) & UDP-Lite (RFC 3828 / IP Proto 136) Perimeter Drop & Inspection-Bypass Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DCCP_RFC4340_UDPLITE_PROTO_BYPASS_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/CIS/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4340 (DCCP)', 'RFC 3828 (UDP-Lite)', 'NIST SP 800-53 SC-7', 'CIS Firewall Benchmark']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ip_proto_33_dccp_and_proto_136_udplite_dropped_at_perimeter', 'Internet and WAN perimeter firewalls explicitly drop IP protocol 33 (DCCP) and IP protocol 136 (UDP-Lite) in both IPv4 and IPv6 zones', 'CRITICAL', 25, 'Deny IP protocol 33 and 136 at all untrusted perimeter zones so attackers cannot tunnel C2 past TCP/UDP-only inspection engines.'), ('default_deny_all_unassigned_ip_protocols_enforced', 'Firewall security policies enforce explicit protocol allowlisting (TCP/UDP/ICMP/ESP) and drop all uncommon IP protocols (e.g. 4, 41, 47, 132, 135)', 'CRITICAL', 25, 'Replace any-protocol permit rules with explicit L4 protocol allowlists to eliminate covert-channel firewall bypass.'), ('linux_host_and_nf_conntrack_dccp_kernel_modules_blacklisted', 'Network appliances and Linux bastion/gateway kernels blacklist dccp and udplite modules to eliminate historic kernel L4 parser CVEs', 'HIGH', 20, 'Blacklist dccp, dccp_ipv4, dccp_ipv6, and nf_conntrack_proto_dccp kernel modules on gateways and servers.'), ('ids_ips_decoders_inspect_or_block_partial_checksum_payloads', 'Inline IPS/NGFW sensors block or alert on UDP-Lite partial-checksum evasion frames and non-standard L4 headers', 'HIGH', 15, 'Enable NGFW protocol-anomaly blocking for non-standard L4 protocols and partial-checksum evasion attempts.'), ('uncommon_ip_protocol_drop_siem_alerts_enabled', 'All denied IP protocol 33/136 and unknown-protocol perimeter hits stream real-time alerts to central SIEM', 'MEDIUM', 15, 'Alert in SIEM on unexpected IP protocol 33/136 traffic to catch red-team or covert exfiltration channels.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ngfw-proto-01', 'platform': 'panos-fortios-nftables-ngfw', 'cidr': '198.51.100.254/32', 'ip_proto_33_dccp_and_proto_136_udplite_dropped_at_perimeter': True, 'default_deny_all_unassigned_ip_protocols_enforced': True, 'linux_host_and_nf_conntrack_dccp_kernel_modules_blacklisted': True, 'ids_ips_decoders_inspect_or_block_partial_checksum_payloads': True, 'uncommon_ip_protocol_drop_siem_alerts_enabled': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dccp-rfc4340-udplite-proto-bypass-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("perimeter_firewalls") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_dccp_rfc4340_udplite_proto_bypass_fw_auditor",
        "title": "Enterprise DCCP (RFC 4340 / IP Proto 33) & UDP-Lite (RFC 3828 / IP Proto 136) Perimeter Drop & Inspection-Bypass Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dccp-rfc4340-udplite-proto-bypass-sec/audit")
async def api_audit_fwv95b(request: Request) -> Dict[str, Any]:
    """Run Enterprise DCCP (RFC 4340 / IP Proto 33) & UDP-Lite (RFC 3828 / IP Proto 136) Perimeter Drop & Inspection-Bypass Guard audit."""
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

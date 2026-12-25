"""Enterprise IP-in-IP (RFC 2003) & 6in4/SIT (RFC 4213) Unauthenticated Protocol-4/41 Tunnel Anti-Spoofing Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPIP_RFC2003_6IN4_TUNNEL_BLOCK_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('ip_proto_4_and_41_blocked_at_untrusted_perimeter', 'Untrusted internet and partner perimeter ACLs deny unauthenticated IP protocol 4 (IP-in-IP) and protocol 41 (6in4/SIT) packets by default', 'CRITICAL', 25, 'Block IP protocol 4 and protocol 41 on all untrusted WAN/edge firewall zones unless bound to an explicit IPsec-protected peer.'), ('authorized_tunnels_wrapped_in_ipsec_esp_transport', 'Any legacy IP-in-IP or 6in4 tunnel required by operations is encapsulated inside authenticated IPsec ESP (RFC 4303) with strict peer IPs', 'CRITICAL', 25, 'Wrap authorized protocol-4/41 tunnels in IPsec ESP transport/tunnel mode and forbid raw unauthenticated decapsulation.'), ('inner_packet_re_inspected_and_urpf_validated', 'Firewalls decapsulate and apply full L3-L7 security policy plus Strict uRPF to inner payloads so protocol-4/41 cannot bypass inspection', 'HIGH', 20, 'Enable full inner-header inspection and Strict uRPF on tunnel interfaces to stop CVE-2020-10136 style decapsulation-bypass attacks.'), ('host_os_sit0_ipip0_kernel_modules_blacklisted', 'Linux/Unix routers, bastion hosts, and cloud workloads blacklist unused `ipip`, `sit`, and `ip6_tunnel` kernel decapsulation modules', 'HIGH', 15, 'Blacklist unused `ipip`, `sit`, and `ip6_tunnel` modules on edge hosts and disable automatic tunnel-interface creation.'), ('proto_4_41_spoof_drop_siem_telemetry', 'Perimeter IP protocol 4/41 drops and unauthorized inner-header decapsulation attempts stream alerts to central SIEM', 'MEDIUM', 15, 'Log and alert on all denied IP protocol 4 and protocol 41 hits at internet/DMZ gateways to catch tunnel-bypass reconnaissance.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'inet-edge-proto41-fw-01', 'platform': 'panos-fortios-nftables-edge', 'cidr': '203.0.113.254/32', 'ip_proto_4_and_41_blocked_at_untrusted_perimeter': True, 'authorized_tunnels_wrapped_in_ipsec_esp_transport': True, 'inner_packet_re_inspected_and_urpf_validated': True, 'host_os_sit0_ipip0_kernel_modules_blacklisted': True, 'proto_4_41_spoof_drop_siem_telemetry': True}

_STANDARDS: list[str] = ['RFC 2003 (IP-in-IP)', 'RFC 4213 (6in4/SIT)', 'RFC 6169 (IPv6 Tunnel Security)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("edge_firewalls")
    items = [x for x in raw_items if isinstance(x, dict)] if isinstance(raw_items, list) and raw_items else [_DEFAULT_ITEM]

    findings: list[dict[str, Any]] = []
    total_possible = 0
    total_earned = 0

    for item in items:
        target = str(item.get("name") or item.get("host") or "unnamed-target")
        platform = str(item.get("platform") or "enterprise-network")
        cidr = str(item.get("cidr") or "192.0.2.1/32")
        for key, desc, severity, weight, remediation in _CHECKS:
            total_possible += weight
            if bool(item.get(key, False)):
                total_earned += weight
            else:
                findings.append(
                    {
                        "target": target,
                        "platform": platform,
                        "cidr": cidr,
                        "control": key,
                        "severity": severity,
                        "description": desc,
                        "remediation": remediation,
                    }
                )

    score = int(round((total_earned / total_possible) * 100)) if total_possible else 0
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    if crit > 0 or score < 70:
        status = "FAIL"
    elif high > 0 or score < 90:
        status = "WARN"
    else:
        status = "PASS"

    return {
        "status": status,
        "score": score,
        "audited_count": len(items),
        "critical_findings": crit,
        "high_findings": high,
        "findings": findings,
        "standards": list(_STANDARDS),
    }


@router.post("/api/v1/network/ipip-rfc2003-6in4-tunnel-block-sec/audit")
async def audit_endpoint(request: Request) -> dict[str, Any]:
    """Authenticated audit endpoint."""
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    _ = apiq.allowed_orgs(tok)
    try:
        body = await request.json()
    except Exception:
        body = {}
    return evaluate_posture(body if isinstance(body, dict) else {})


def register(app: Any, T: Any = None) -> None:
    """Register router with FastAPI app."""
    app.include_router(router)

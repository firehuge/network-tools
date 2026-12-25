"""Enterprise IPv6 Happy-Eyeballs v2 (RFC 8305) Dual-Stack Firewall Policy-Parity Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_IPV6_RFC8305_DUALSTACK_PARITY_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8305 (Happy Eyeballs Version 2: Better Connectivity Using Concurrency)', 'NIST SP 800-119 (Guidelines for the Secure Deployment of IPv6 - Dual-Stack Parity)', 'CIS Benchmark Dual-Stack Firewall Policy Equivalence', 'NIST SP 800-53 SC-7 / CM-6']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ipv4_and_ipv6_security_rules_maintain_100_percent_policy_parity', 'Every perimeter, DMZ, and east-west firewall enforces strict IPv4/IPv6 policy parity so clients racing AAAA via Happy-Eyeballs v2 (RFC 8305) cannot bypass IPv4-only block rules', 'CRITICAL', 25, 'Audit and unify IPv4 and IPv6 firewall rulebases using dual-stack address-groups with zero IPv6 shadow-allow drift.'), ('threat_prevention_ips_and_tls_decryption_profiles_identical_on_v6', 'IPS, Anti-Spyware, URL-Filtering, DNS-Security, and TLS-Inspection profiles applied to IPv4 rules are identically attached to IPv6 rules', 'CRITICAL', 25, 'Attach identical IPS, URL, DNS, and SSL/TLS inspection security profiles to all IPv6 allow policies.'), ('default_deny_all_ipv6_rule_explicit_and_logged_on_every_zone', 'Every security zone includes an explicit logged `deny ipv6 any any` fallback rule, even on IPv4-only legacy VLANs to block rogue IPv6 tunneling', 'HIGH', 20, 'Deploy an explicit logged IPv6 default-deny rule on every firewall zone, including IPv4-only segments.'), ('dual_stack_geoip_and_edl_threat_feeds_include_ipv6_indicators', 'External Dynamic Lists (EDLs), threat-intel blocklists, and GeoIP policies ingest both IPv4 and IPv6 indicators so malicious v6 hosts are blocked equally', 'HIGH', 15, 'Verify all firewall EDL and threat-intel feeds populate both IPv4 and IPv6 block objects.'), ('ipv4_vs_ipv6_policy_parity_drift_and_v6_shadow_hits_alerted_siem', 'Automated nightly dual-stack rule-parity diffs and unexpected IPv6 allow-rule hits on IPv4-blocked destinations stream alerts to SIEM/SecOps', 'MEDIUM', 15, 'Run automated IPv4/IPv6 firewall policy-parity drift checks and stream parity violations to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-dualstack-fw-01', 'platform': 'panos-fortios-pfsense-f5-iosxe-junos-nftables', 'cidr': '2001:db8:223::1/128', 'ipv4_and_ipv6_security_rules_maintain_100_percent_policy_parity': True, 'threat_prevention_ips_and_tls_decryption_profiles_identical_on_v6': True, 'default_deny_all_ipv6_rule_explicit_and_logged_on_every_zone': True, 'dual_stack_geoip_and_edl_threat_feeds_include_ipv6_indicators': True, 'ipv4_vs_ipv6_policy_parity_drift_and_v6_shadow_hits_alerted_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ipv6-rfc8305-dualstack-parity-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('dualstack_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ipv6_rfc8305_dualstack_fw_policy_parity_auditor',
        "title": 'Enterprise IPv6 Happy-Eyeballs v2 (RFC 8305) Dual-Stack Firewall Policy-Parity Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ipv6-rfc8305-dualstack-parity-sec/audit")
async def api_audit_fwv113b(request: Request) -> Dict[str, Any]:
    """Run Enterprise IPv6 Happy-Eyeballs v2 (RFC 8305) Dual-Stack Firewall Policy-Parity Guard audit."""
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

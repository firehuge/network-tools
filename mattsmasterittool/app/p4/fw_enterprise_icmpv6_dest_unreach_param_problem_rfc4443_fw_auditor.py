"""Enterprise ICMPv6 Type 1 Destination-Unreachable & Type 4 Parameter-Problem (RFC 4443) Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_ICMPV6_TYPE1_TYPE4_RFC4443_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4443 (ICMPv6 Type 1 Destination Unreachable & Type 4 Parameter Problem)', 'RFC 4890 (Recommendations for Filtering ICMPv6 Messages in Firewalls - Sec 4.3/4.4)', 'RFC 5927 (ICMP Attacks Against TCP - Blind Hard-Error Reset Mitigation)', 'NIST SP 800-53 SC-5 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('icmpv6_type1_and_type4_validated_against_active_stateful_flows', 'Perimeter firewalls permit inbound ICMPv6 `Type 1` (`Destination Unreachable`) and `Type 4` (`Parameter Problem`) strictly when their embedded payload matches an active stateful session (`RFC 4890`)', 'CRITICAL', 25, 'Require stateful session-payload correlation for inbound ICMPv6 `Type 1` and `Type 4` error messages on all perimeter firewalls.'), ('icmpv6_error_generation_rate_limited_to_prevent_cpu_and_scan_oracle', 'Routers and firewalls rate-limit outbound ICMPv6 `Type 1` (`Code 1` Admin-Prohibited / `Code 3` Address-Unreachable / `Code 4` Port-Unreachable) to prevent scan-oracle leaks and CPU exhaustion', 'CRITICAL', 25, 'Configure strict outbound ICMPv6 error-generation rate limits and prefer silent `drop` over `Type 1 Code 1` on untrusted external zones.'), ('tcp_stacks_and_adcs_ignore_unverified_blind_icmpv6_hard_errors_rfc5927', 'Edge ADCs and hardened hosts enforce `RFC 5927` TCP sequence-number verification on embedded ICMPv6 `Type 1` errors so spoofed packets cannot tear down active TCP connections', 'HIGH', 20, 'Enable `RFC 5927` embedded TCP sequence-number validation on edge load balancers and firewalls.'), ('icmpv6_type4_code0_1_2_preserved_statefully_for_ext_hdr_diagnostics', 'Statefully matched ICMPv6 `Type 4` (`Codes 0/1/2` Erroneous Header / Unrecognized Next Header / Option) are permitted for legitimate IPv6 path diagnostics while dropping unsolicited probes', 'HIGH', 15, 'Allow statefully correlated ICMPv6 `Type 4 Codes 0-2` per `RFC 4890` while dropping unsolicited `Type 4` packets.'), ('unsolicited_icmpv6_type1_type4_spoof_drops_streamed_siem', 'Dropped unsolicited ICMPv6 `Type 1`/`Type 4` spoof attempts and high outbound `Type 1` generation spikes stream alerts to SIEM/SOC', 'MEDIUM', 15, 'Forward unsolicited ICMPv6 `Type 1`/`Type 4` drops and error-rate spikes to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-ipv6-icmp4443-01', 'platform': 'panos-fortios-iosxe-junos-pfsense-f5-checkpoint-vyos', 'cidr': '2001:db8:334::/48', 'icmpv6_type1_and_type4_validated_against_active_stateful_flows': True, 'icmpv6_error_generation_rate_limited_to_prevent_cpu_and_scan_oracle': True, 'tcp_stacks_and_adcs_ignore_unverified_blind_icmpv6_hard_errors_rfc5927': True, 'icmpv6_type4_code0_1_2_preserved_statefully_for_ext_hdr_diagnostics': True, 'unsolicited_icmpv6_type1_type4_spoof_drops_streamed_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for icmpv6-type1-type4-rfc4443-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ipv6_perimeter_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_icmpv6_dest_unreach_param_problem_rfc4443_fw_auditor',
        "title": 'Enterprise ICMPv6 Type 1 Destination-Unreachable & Type 4 Parameter-Problem (RFC 4443) Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/icmpv6-type1-type4-rfc4443-sec/audit")
async def api_audit_fwv123d(request: Request) -> Dict[str, Any]:
    """Run Enterprise ICMPv6 Type 1 Destination-Unreachable & Type 4 Parameter-Problem (RFC 4443) Guard audit."""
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

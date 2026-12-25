"""Enterprise ICMPv4 Source-Quench (RFC 6633) & Timestamp/Address-Mask Info-Leak Drop Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_ICMP_RFC6633_TIMESTAMP_DROP_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6633 (Deprecation of ICMP Source Quench Messages - Type 4)', 'RFC 792 / RFC 950 (ICMP Timestamp Type 13/14 & Address Mask Type 17/18)', 'CIS Benchmark / PCI DSS v4.0 Perimeter ICMP Hygiene', 'NIST SP 800-53 SC-7 / CM-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('icmp_type4_source_quench_dropped_inbound_and_never_generated', 'All perimeter firewalls and routers drop deprecated ICMPv4 `Type 4` (`Source Quench`, RFC 6633) so off-path attackers cannot throttle TCP throughput to near-zero', 'CRITICAL', 25, 'Drop ICMPv4 `Type 4` (`Source Quench`) at all perimeter firewalls and disable generation on routers.'), ('icmp_type13_14_timestamp_requests_and_replies_blocked_at_edge', 'Edge firewalls drop ICMPv4 `Type 13/14` (`Timestamp Request/Reply`) to eliminate remote clock-skew fingerprinting and legacy scanner findings', 'CRITICAL', 25, 'Block ICMPv4 `Type 13` and `Type 14` (`Timestamp`) across all external firewall interfaces and host stacks.'), ('icmp_type17_18_address_mask_and_type15_16_info_blocked', 'Edge firewalls and routers drop deprecated ICMPv4 `Type 17/18` (`Address Mask`) and `Type 15/16` (`Information Request/Reply`) to prevent subnet-mask disclosure', 'HIGH', 20, 'Drop ICMPv4 `Type 15-18` (`Information` and `Address Mask`) on all perimeter and DMZ interfaces.'), ('essential_icmp_type3_code4_ptb_and_rate_limited_echo_preserved', 'Strict ICMP allowlists preserve essential `Type 3 Code 4` (`Fragmentation Needed` for PMTUD) and rate-limited diagnostics while dropping all deprecated types', 'HIGH', 15, 'Keep `Type 3 Code 4` (`Fragmentation Needed`) permitted for PMTUD while blocking all non-essential ICMPv4 types.'), ('deprecated_icmp_type_probes_and_source_quench_drops_logged_siem', 'Dropped ICMPv4 `Type 4`, `13/14`, and `17/18` probe packets stream reconnaissance alerts to SIEM/SOC', 'MEDIUM', 15, 'Log and export deprecated ICMPv4 type drops (`Type 4/13/14/17/18`) to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-fw-icmp6633-01', 'platform': 'panos-fortios-iosxe-junos-pfsense-f5-checkpoint', 'cidr': '198.51.100.312/32', 'icmp_type4_source_quench_dropped_inbound_and_never_generated': True, 'icmp_type13_14_timestamp_requests_and_replies_blocked_at_edge': True, 'icmp_type17_18_address_mask_and_type15_16_info_blocked': True, 'essential_icmp_type3_code4_ptb_and_rate_limited_echo_preserved': True, 'deprecated_icmp_type_probes_and_source_quench_drops_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for icmp-rfc6633-timestamp-drop-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('perimeter_firewalls') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_icmp_source_quench_rfc6633_timestamp_mask_fw_auditor',
        "title": 'Enterprise ICMPv4 Source-Quench (RFC 6633) & Timestamp/Address-Mask Info-Leak Drop Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/icmp-rfc6633-timestamp-drop-sec/audit")
async def api_audit_fwv121b(request: Request) -> Dict[str, Any]:
    """Run Enterprise ICMPv4 Source-Quench (RFC 6633) & Timestamp/Address-Mask Info-Leak Drop Guard audit."""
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

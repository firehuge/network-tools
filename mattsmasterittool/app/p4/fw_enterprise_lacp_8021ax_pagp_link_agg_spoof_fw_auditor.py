"""Enterprise IEEE 802.1AX LACP / PAgP Link-Aggregation Spoofing, Individual-Fallback & Trunk-Hijack Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_LACP_8021AX_PAGP_LINK_AGG_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('lacp_active_only_no_static_on_or_legacy_pagp', 'Link-aggregation bundles enforce IEEE 802.1AX LACP (`active`) exclusively; unverified static `mode on` and legacy proprietary PAgP disabled', 'CRITICAL', 25, 'Convert all port-channels to IEEE 802.1AX LACP active mode and remove static `mode on` / PAgP bundles that can silently form loops.'), ('lacp_suspend_individual_blocks_unbundled_bypass', 'LACP port-channels enforce `lacp suspend-individual` (disable fallback-to-individual) so misconfigured/rogue ports cannot bypass trunk policy', 'CRITICAL', 25, 'Enable `lacp suspend-individual` on every server and inter-switch LAG so non-LACP rogue hosts are suspended instead of promoted to standalone.'), ('deterministic_lacp_system_priority_and_min_links', 'Core and aggregation switches pin deterministic LACP system-priority, `min-links` thresholds, and fast-rate (1s) dead-member detection', 'HIGH', 20, 'Configure explicit LACP system-priority, `port-channel min-links`, and LACP fast-rate timers on all redundant uplinks.'), ('member_port_config_parity_and_macsec_underlay', 'Every LAG member interface maintains strict MTU/VLAN/storm-control parity and optional MACsec (802.1AE) link encryption on inter-building fibers', 'HIGH', 15, 'Enforce automated port-channel member config-parity checks and MACsec encryption on dark-fiber/inter-building LACP bundles.'), ('lacp_partner_mismatch_and_suspend_siem_alerts', 'LACP partner-ID mismatches, individual-port suspensions, and min-links bundle drops stream alerts to central SIEM', 'MEDIUM', 15, 'Forward LACP partner-mismatch, bundle-degraded, and suspend-individual syslogs to NOC/SIEM for rapid cable-swap or spoof detection.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'dc-agg-lacp-lag-01', 'platform': 'eos-nxos-junos-8021ax', 'cidr': '192.0.2.196/32', 'lacp_active_only_no_static_on_or_legacy_pagp': True, 'lacp_suspend_individual_blocks_unbundled_bypass': True, 'deterministic_lacp_system_priority_and_min_links': True, 'member_port_config_parity_and_macsec_underlay': True, 'lacp_partner_mismatch_and_suspend_siem_alerts': True}

_STANDARDS: list[str] = ['IEEE 802.1AX (LACP)', 'IEEE 802.1Q', 'DISA L2 Switch STIG', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("lag_switches")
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


@router.post("/api/v1/network/lacp-8021ax-pagp-link-agg-sec/audit")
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

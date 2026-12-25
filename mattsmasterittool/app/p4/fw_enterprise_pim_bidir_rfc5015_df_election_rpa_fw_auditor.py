"""Enterprise Bidirectional PIM (RFC 5015) Designated-Forwarder Election & RPA Spoofing Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_PIM_BIDIR_DF_ELECTION_RPA_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('pim_neighbor_filter_and_ipsec_auth_on_df_links', 'BIDIR-PIM routers enforce explicit neighbor-filters and IPsec/AH authentication (RFC 5796) on Designated Forwarder (DF) election links', 'CRITICAL', 25, 'Apply strict PIM neighbor-filter ACLs and RFC 5796 IPsec authentication so rogue hosts cannot hijack BIDIR-PIM DF election.'), ('static_rpa_or_authenticated_bsr_group_range_bound', 'Rendezvous Point Addresses (RPAs) are statically pinned or learned via scoped, filtered BSR within an explicit BIDIR group prefix-list', 'CRITICAL', 25, 'Pin BIDIR-PIM RPA mappings explicitly and filter unauthorized Auto-RP/BSR candidate-RP announcements at every distribution boundary.'), ('df_backoff_and_offer_timer_loop_guard', 'BIDIR-PIM DF election enforces RFC 5015 backoff/pass/winner state validation and rejects malformed metric-preference offers', 'HIGH', 20, 'Verify BIDIR-PIM DF election timers and interface-level multicast loop guards across every redundant multi-access segment.'), ('edge_access_ports_pim_passive_and_igmp_scoped', 'Access-layer VLANs and host-facing SVIs run PIM passive mode with strict IGMPv3/MLDv2 group-range allowlists', 'HIGH', 15, 'Enable PIM passive on all user/server SVIs and restrict IGMP/MLD joins to authorized enterprise BIDIR multicast groups.'), ('df_winner_change_and_rpa_flap_siem_alerts', 'Unexpected BIDIR-PIM DF winner transitions, unauthorized PIM Hellos, and RPA reachability drops stream alerts to central SIEM', 'MEDIUM', 15, 'Forward PIM neighbor-down, DF-election-change, and unauthorized-RP syslogs to NOC/SIEM for real-time multicast hijack alerting.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'core-bidir-pim-df-01', 'platform': 'nxos-iosxe-junos-bidir-pim', 'cidr': '192.0.2.254/32', 'pim_neighbor_filter_and_ipsec_auth_on_df_links': True, 'static_rpa_or_authenticated_bsr_group_range_bound': True, 'df_backoff_and_offer_timer_loop_guard': True, 'edge_access_ports_pim_passive_and_igmp_scoped': True, 'df_winner_change_and_rpa_flap_siem_alerts': True}

_STANDARDS: list[str] = ['RFC 5015 (BIDIR-PIM)', 'RFC 7761 (PIM-SM)', 'RFC 5796 (PIM Auth)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("bidir_routers")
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


@router.post("/api/v1/network/pim-bidir-df-election-rpa-sec/audit")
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

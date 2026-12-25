"""Enterprise OSPF Stub Router Advertisement (RFC 6987 / max-metric) Graceful-Drain Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_OSPF_STUB_RFC6987_DRAIN_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6987 (OSPF Stub Router Advertisement - MaxLinkMetric 0xFFFF)', 'RFC 3137 (OSPF Stub Router Advertisement - Legacy Reference)', 'RFC 5340 (OSPF for IPv6 - R-bit Clearing for Transit Avoidance)', 'NIST SP 800-53 CP-10 / SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('ospf_max_metric_router_lsa_on_startup_wait_for_bgp_enabled', 'All BGP-transit OSPF routers configure `max-metric router-lsa on-startup wait-for-bgp` (`RFC 6987`, metric `65535`) so rebooting routers never black-hole transit traffic before BGP converges', 'CRITICAL', 25, 'Configure `max-metric router-lsa on-startup wait-for-bgp` (and OSPFv3 R-bit stub-router on-startup) on all transit routers.'), ('maintenance_drain_runbook_uses_rfc6987_max_metric_before_reload', 'Planned router/firewall maintenance runbooks advertise `RFC 6987` `max-metric router-lsa` (`include-stub` / `external-lsa`) to drain transit flows cleanly before reboot or upgrade', 'CRITICAL', 25, 'Standardize `max-metric router-lsa` graceful-drain activation before every planned core router/firewall reload.'), ('ospfv3_r_bit_clearing_and_max_metric_parity_configured_for_ipv6', 'Dual-stack OSPFv3 routers maintain full parity by clearing the Router-LSA `R-bit` (`RFC 5340`) during startup and planned maintenance drains', 'HIGH', 20, 'Verify OSPFv3 `max-metric router-lsa on-startup` / R-bit clearing matches OSPFv2 across all dual-stack routers.'), ('stub_router_max_metric_bounded_timer_prevents_permanent_cost_out', '`on-startup` stub-router timers are bounded (`120-600s` max) so a stalled BGP session cannot leave a healthy router permanently costed out of the IGP', 'HIGH', 15, 'Set an explicit upper-bound timer (`wait-for-bgp` or `300s`) on OSPF `on-startup` stub-router advertisements.'), ('ospf_max_metric_state_transitions_streamed_to_siem_noc', 'OSPFv2 `65535` `MaxLinkMetric` and OSPFv3 `R-bit` stub-router transitions stream real-time change alerts to SIEM/NOC', 'MEDIUM', 15, 'Alert NOC/SIEM whenever any core router enters or remains in `RFC 6987` stub-router drain state.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-ospf-stub-01', 'platform': 'iosxe-iosxr-nxos-junos-arista-frr-panos-fortios', 'cidr': '198.51.100.302/32', 'ospf_max_metric_router_lsa_on_startup_wait_for_bgp_enabled': True, 'maintenance_drain_runbook_uses_rfc6987_max_metric_before_reload': True, 'ospfv3_r_bit_clearing_and_max_metric_parity_configured_for_ipv6': True, 'stub_router_max_metric_bounded_timer_prevents_permanent_cost_out': True, 'ospf_max_metric_state_transitions_streamed_to_siem_noc': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for ospf-stub-rfc6987-drain-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('ospf_core_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_ospf_stub_router_rfc6987_max_metric_drain_fw_auditor',
        "title": 'Enterprise OSPF Stub Router Advertisement (RFC 6987 / max-metric) Graceful-Drain Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/ospf-stub-rfc6987-drain-sec/audit")
async def api_audit_fwv120b(request: Request) -> Dict[str, Any]:
    """Run Enterprise OSPF Stub Router Advertisement (RFC 6987 / max-metric) Graceful-Drain Guard audit."""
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

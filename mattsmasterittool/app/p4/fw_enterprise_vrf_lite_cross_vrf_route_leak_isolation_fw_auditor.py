"""Enterprise VRF-Lite & Cross-VRF Route-Leaking (import/export) Tenant-Isolation & Firewall-Chokepoint Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_VRF_LITE_CROSS_VRF_LEAK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 4364 (BGP/MPLS IP VPNs / Route-Targets)', 'NIST SP 800-53 SC-7 / AC-4', 'PCI-DSS Req 1.3 (CDE Segmentation)']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('cross_vrf_route_leaking_blocked_or_forced_through_stateful_fw', 'Direct router-level cross-VRF route leaking (`import ipv4 unicast` / `route-target import`) between different trust zones is blocked so inter-VRF traffic must traverse a stateful firewall', 'CRITICAL', 25, 'Remove direct cross-zone VRF route-leaking and route inter-VRF traffic exclusively through dedicated stateful NGFW security zones.'), ('explicit_import_export_maps_bound_shared_services_vrf_prefixes', 'Any approved shared-services VRF leak enforces explicit prefix-list `import map` / `export map` filters rather than wildcard Route-Target imports', 'CRITICAL', 25, 'Attach strict `/32` or explicit subnet `import map` and `export map` prefix lists to every shared-services VRF Route-Target.'), ('vrf_maximum_routes_limits_prevent_cross_tenant_rib_exhaustion', 'Every tenant and guest VRF configures `maximum routes` with warning thresholds so one compromised VRF cannot exhaust global switch/router FIB TCAM', 'HIGH', 20, 'Configure per-VRF `maximum routes` and warning thresholds on every VRF-Lite and PE router.'), ('vrf_subinterface_8021q_vlan_to_vrf_binding_audited_for_drift', 'VRF-Lite 802.1Q trunk subinterfaces maintain deterministic VLAN-to-VRF bindings with zero default/global-table fallback interfaces', 'HIGH', 15, 'Audit all VRF-Lite subinterfaces to ensure no tenant VLAN accidentally binds to the global routing table.'), ('vrf_route_limit_breaches_and_rt_config_drift_streamed_to_siem', 'Per-VRF route-limit warnings, new Route-Target import changes, and global-table leak detections stream alerts to SIEM', 'MEDIUM', 15, 'Export VRF max-route syslog traps and automated Route-Target config-drift diffs into SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'dc-core-vrf-lite-01', 'platform': 'iosxe-nxos-arista-junos-vrf', 'cidr': '198.51.100.215/32', 'cross_vrf_route_leaking_blocked_or_forced_through_stateful_fw': True, 'explicit_import_export_maps_bound_shared_services_vrf_prefixes': True, 'vrf_maximum_routes_limits_prevent_cross_tenant_rib_exhaustion': True, 'vrf_subinterface_8021q_vlan_to_vrf_binding_audited_for_drift': True, 'vrf_route_limit_breaches_and_rt_config_drift_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for vrf-lite-cross-vrf-leak-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('vrf_routers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_vrf_lite_cross_vrf_route_leak_isolation_fw_auditor',
        "title": 'Enterprise VRF-Lite & Cross-VRF Route-Leaking (import/export) Tenant-Isolation & Firewall-Chokepoint Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/vrf-lite-cross-vrf-leak-sec/audit")
async def api_audit_fwv102b(request: Request) -> Dict[str, Any]:
    """Run Enterprise VRF-Lite & Cross-VRF Route-Leaking (import/export) Tenant-Isolation & Firewall-Chokepoint Guard audit."""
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

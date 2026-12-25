"""Enterprise MPLS Penultimate Hop Popping (PHP) & Explicit-Null (RFC 3032) Label-0 Spoof & QoS-EXP Integrity Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MPLS_PHP_EXPLICIT_NULL_RFC3032_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 3032 (MPLS Label Stack Encoding)', 'RFC 3270 (MPLS DiffServ)', 'RFC 4381 (MPLS Core Security)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('untrusted_ce_ports_drop_mpls_ethertype_0x8847_and_label_0_2', 'Customer/access CE interfaces unconditionally drop MPLS EtherType 0x8847/0x8848 and forged Explicit-Null labels (0 and 2) to block label-stack injection', 'CRITICAL', 25, 'Disable MPLS forwarding on all untrusted CE/access ports and drop EtherType 0x8847/0x8848 at L2/L3 PE borders.'), ('explicit_null_preserves_end_to_end_exp_tc_qos_markings', 'Explicit-Null (Label 0 for IPv4, Label 2 for IPv6) is configured on DiffServ-sensitive LSPs so PHP does not strip MPLS TC/EXP priority bits on the final hop', 'CRITICAL', 25, 'Configure `mpls ldp explicit-null` on QoS-critical PE routers so egress DSCP/EXP classification remains intact end-to-end.'), ('ttl_propagation_disabled_to_hide_internal_p_core_topology', 'MPLS IP-TTL propagation (`no mpls ip propagate-ttl`) is disabled at ingress PEs so external traceroutes cannot enumerate internal P-router core hops', 'HIGH', 20, 'Disable MPLS TTL propagation on PE routers to shield internal MPLS core topology from external reconnaissance.'), ('reserved_special_purpose_labels_0_to_15_strictly_validated', 'Hardware forwarding planes strictly validate RFC 3032/7274 special-purpose labels (0-15) and drop unexpected Router-Alert (Label 1) packets on transit interfaces', 'HIGH', 15, 'Rate-limit or drop MPLS Router-Alert (Label 1) punt traffic on core interfaces to prevent control-plane CPU DoS.'), ('mpls_label_spoof_drops_and_ttl_expiry_punts_streamed_to_siem', 'Unauthorized MPLS-frame drops on CE ports and Label-1 Router-Alert punt spikes stream real-time alerts to SIEM', 'MEDIUM', 15, 'Export MPLS CE-port drop counters and Router-Alert punt anomalies into SIEM for backbone integrity monitoring.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-mpls-pe-expnull-01', 'platform': 'iosxr-junos-nokia-mpls', 'cidr': '198.51.100.241/32', 'untrusted_ce_ports_drop_mpls_ethertype_0x8847_and_label_0_2': True, 'explicit_null_preserves_end_to_end_exp_tc_qos_markings': True, 'ttl_propagation_disabled_to_hide_internal_p_core_topology': True, 'reserved_special_purpose_labels_0_to_15_strictly_validated': True, 'mpls_label_spoof_drops_and_ttl_expiry_punts_streamed_to_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for mpls-php-explicit-null-rfc3032-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('mpls_edges') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_mpls_php_explicit_null_rfc3032_exp_fw_auditor',
        "title": 'Enterprise MPLS Penultimate Hop Popping (PHP) & Explicit-Null (RFC 3032) Label-0 Spoof & QoS-EXP Integrity Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/mpls-php-explicit-null-rfc3032-sec/audit")
async def api_audit_fwv99b(request: Request) -> Dict[str, Any]:
    """Run Enterprise MPLS Penultimate Hop Popping (PHP) & Explicit-Null (RFC 3032) Label-0 Spoof & QoS-EXP Integrity Guard audit."""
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

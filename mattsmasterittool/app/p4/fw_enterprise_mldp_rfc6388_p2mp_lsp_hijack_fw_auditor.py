"""Enterprise mLDP (RFC 6388) & P2MP RSVP-TE (RFC 4875) Multicast LSP Tree-Hijack & Opaque-FEC Spoof Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MLDP_RFC6388_P2MP_LSP_HIJACK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6388 (mLDP)', 'RFC 4875 (P2MP RSVP-TE)', 'RFC 5920 (MPLS Sec)', 'NIST SP 800-53 SC-7']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('mldp_tcp_646_sessions_enforce_tcp_ao_or_md5_auth', 'All mLDP (RFC 6388) and P2MP RSVP-TE control sessions enforce TCP-AO (RFC 5925) or strong rotated MD5/HMAC authentication', 'CRITICAL', 25, 'Require TCP-AO/HMAC authentication on every LDP/mLDP peering and RSVP-TE P2MP interface to block forged multicast tree joins.'), ('root_node_allowlist_and_opaque_fec_filter_enforced', 'mLDP leaf/transit routers restrict accepted P2MP/MP2MP root-node addresses to verified PE/RP loopbacks and filter opaque FEC types', 'CRITICAL', 25, 'Apply mLDP root-address prefix-lists and opaque-value policy filters so rogue nodes cannot graft onto enterprise multicast trees.'), ('mpls_labels_dropped_on_all_customer_ce_uni_interfaces', 'Customer-facing CE/UNI interfaces drop labeled MPLS frames (EtherType 0x8847/0x8848) preventing data-plane P2MP LSP spoofing', 'HIGH', 20, 'Disable MPLS forwarding on all untrusted CE/access interfaces so external hosts cannot inject packets into P2MP LSPs.'), ('mldp_max_lsp_limit_and_recursive_fec_bounded', 'Per-peer mLDP LSP creation caps and recursive-FEC depth bounds prevent label-table exhaustion and replication-storm DoS', 'HIGH', 15, 'Configure mLDP maximum-LSP thresholds and CoPP limits on LDP label-mapping messages across P/PE routers.'), ('mldp_unauth_root_and_tree_graft_siem_alerts', 'Rejected mLDP root-node joins, LDP auth failures, and P2MP LSP tear/graft anomalies stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Forward mLDP authentication and FEC-filter rejection syslogs to SIEM for rapid multicast-core intrusion detection.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-mldp-p-01', 'platform': 'iosxr-junos-nokia-mldp', 'cidr': '192.0.2.250/32', 'mldp_tcp_646_sessions_enforce_tcp_ao_or_md5_auth': True, 'root_node_allowlist_and_opaque_fec_filter_enforced': True, 'mpls_labels_dropped_on_all_customer_ce_uni_interfaces': True, 'mldp_max_lsp_limit_and_recursive_fec_bounded': True, 'mldp_unauth_root_and_tree_graft_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for mldp-rfc6388-p2mp-lsp-hijack-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("mldp_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_mldp_rfc6388_p2mp_lsp_hijack_fw_auditor",
        "title": "Enterprise mLDP (RFC 6388) & P2MP RSVP-TE (RFC 4875) Multicast LSP Tree-Hijack & Opaque-FEC Spoof Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/mldp-rfc6388-p2mp-lsp-hijack-sec/audit")
async def api_audit_fwv93a(request: Request) -> Dict[str, Any]:
    """Run Enterprise mLDP (RFC 6388) & P2MP RSVP-TE (RFC 4875) Multicast LSP Tree-Hijack & Opaque-FEC Spoof Guard audit."""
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

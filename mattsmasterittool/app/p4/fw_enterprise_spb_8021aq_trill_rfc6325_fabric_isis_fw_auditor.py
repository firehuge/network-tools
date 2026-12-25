"""Enterprise IEEE 802.1aq Shortest Path Bridging (SPB) & TRILL (RFC 6325) Fabric IS-IS Control-Plane Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_SPB_8021AQ_TRILL_FABRIC_ISIS_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('fabric_isis_hmac_sha256_adjacency_auth', 'SPB (802.1aq) / TRILL (RFC 6325) fabric IS-IS adjacencies require cryptographic HMAC-SHA-256 authentication on every NNI link', 'CRITICAL', 25, 'Enable IS-IS cryptographic authentication on all SPB/TRILL fabric links so rogue switches cannot inject fake LSPs or RBridge nicknames.'), ('uni_edge_ports_block_spb_isid_and_trill_ethertype', 'Host/UNI access ports strictly drop inbound 802.1ah I-TAG (0x88e7), TRILL (0x22f3), and fabric IS-IS control frames', 'CRITICAL', 25, 'Filter EtherTypes 0x88e7, 0x88a8, and 0x22f3 on all access/UNI ports to prevent tenant-to-fabric frame injection.'), ('isid_vrf_tenant_isolation_and_bvid_pinning', 'Every SPB I-SID / TRILL Fine-Grained Label maps to an explicit tenant VRF with pinned B-VLANs and zero cross-tenant I-SID leakage', 'HIGH', 20, 'Audit I-SID-to-VRF bindings and B-VLAN allowlists across every BEB/RBridge to guarantee deterministic multi-tenant L2/L3 isolation.'), ('rpf_check_and_nickname_collision_guard', 'SPB/TRILL transit nodes enforce strict Reverse Path Forwarding (RPF) on B-MAC/nickname trees and deterministic nickname allocation', 'HIGH', 15, 'Pin deterministic B-MAC / RBridge nickname IDs and verify hardware RPF checks on all fabric multicast distribution trees.'), ('spb_trill_adjacency_auth_fail_siem_alerts', 'SPB/TRILL IS-IS auth failures, nickname collisions, and unauthorized UNI EtherType drops stream alerts to central SIEM', 'MEDIUM', 15, 'Export SPB/TRILL control-plane auth rejections and UNI EtherType violation counters to SIEM for immediate fabric-tamper response.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'campus-spb-beb-01', 'platform': 'voss-fabricengine-trill-spb', 'cidr': '198.51.100.254/32', 'fabric_isis_hmac_sha256_adjacency_auth': True, 'uni_edge_ports_block_spb_isid_and_trill_ethertype': True, 'isid_vrf_tenant_isolation_and_bvid_pinning': True, 'rpf_check_and_nickname_collision_guard': True, 'spb_trill_adjacency_auth_fail_siem_alerts': True}

_STANDARDS: list[str] = ['IEEE 802.1aq (SPB)', 'RFC 6325 (TRILL)', 'RFC 5310 (IS-IS Auth)', 'NIST SP 800-53 SC-7']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("fabric_bridges")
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


@router.post("/api/v1/network/spb-8021aq-trill-fabric-isis-sec/audit")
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

"""Enterprise Babel (RFC 8966 / RFC 8967) & Mesh Routing HMAC-SHA256 / DTLS Peer-Auth & Rogue-Prefix Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_BABEL_RFC8966_HMAC_MESH_ROUTING_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 8966 (Babel)', 'RFC 8967 (Babel MAC)', 'RFC 8968 (Babel DTLS)', 'NIST SP 800-53 SC-8']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('babel_rfc8967_hmac_sha256_or_dtls_mandatory', 'All Babel (UDP 6696) mesh routing adjacencies mandate RFC 8967 HMAC-SHA256/BLAKE2s authentication or RFC 8968 DTLS encryption', 'CRITICAL', 25, 'Require RFC 8967 MAC authentication (HMAC-SHA256) or RFC 8968 DTLS on every Babel interface and reject unauthenticated packets.'), ('udp_6696_link_local_restricted_and_perimeter_blocked', 'Perimeter and untrusted access ACLs block UDP port 6696 and enforce link-local TTL/hop-limit=1 validation on mesh segments', 'CRITICAL', 25, 'Drop UDP/6696 on non-mesh zones and verify link-local source scoping so off-link attackers cannot inject mesh routes.'), ('strict_prefix_import_filters_and_max_route_cap', 'Babel import/export filters allow only approved mesh prefix ranges and enforce per-neighbor max-prefix limits', 'HIGH', 20, 'Configure explicit Babel in/out prefix filters and block default-route or overlapping RFC 1918/production prefix hijacks.'), ('hmac_key_rotation_and_replay_index_enforced', 'Babel authentication keys rotate on a defined schedule with unique per-deployment keysets and strict RFC 8967 PC/index replay defense', 'HIGH', 15, 'Rotate Babel HMAC keys via hitless dual-key rollover and verify monotonic packet-counter replay protection.'), ('babel_auth_failure_and_rogue_peer_siem_alerts', 'Invalid Babel MAC/DTLS handshakes and rejected prefix announcements stream alerts to central SIEM', 'MEDIUM', 15, 'Export Babel authentication-failure and prefix-rejection logs to SIEM to catch rogue mesh nodes.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'branch-mesh-babel-01', 'platform': 'frr-bird-openwrt-babel', 'cidr': '203.0.113.220/32', 'babel_rfc8967_hmac_sha256_or_dtls_mandatory': True, 'udp_6696_link_local_restricted_and_perimeter_blocked': True, 'strict_prefix_import_filters_and_max_route_cap': True, 'hmac_key_rotation_and_replay_index_enforced': True, 'babel_auth_failure_and_rogue_peer_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for babel-rfc8966-hmac-mesh-routing-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("mesh_routers") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_babel_rfc8966_hmac_mesh_routing_fw_auditor",
        "title": "Enterprise Babel (RFC 8966 / RFC 8967) & Mesh Routing HMAC-SHA256 / DTLS Peer-Auth & Rogue-Prefix Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/babel-rfc8966-hmac-mesh-routing-sec/audit")
async def api_audit_fwv90c(request: Request) -> Dict[str, Any]:
    """Run Enterprise Babel (RFC 8966 / RFC 8967) & Mesh Routing HMAC-SHA256 / DTLS Peer-Auth & Rogue-Prefix Guard audit."""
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

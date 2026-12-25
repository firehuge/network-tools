"""Enterprise DNS DNAME (RFC 6672) Subtree-Redirection Loop & Synthesis Amplification Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DNS_DNAME_RFC6672_LOOP_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 6672 (DNAME Redirection in the DNS)', 'RFC 9156 / DNS Resolver CNAME/DNAME Chain-Depth Hardening', 'CVE-2016-2775 / DNS Synthesis & Query-Restart Amplification Mitigation', 'NIST SP 800-53 SC-5 / SC-20']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('resolver_cname_dname_chain_depth_and_query_restarts_capped', 'Recursive DNS resolvers cap `CNAME`/`DNAME` (`RFC 6672`) redirection chain depth (`<= 8-11` hops) and total query restarts to defeat infinite subtree-loop CPU exhaustion', 'CRITICAL', 25, 'Enforce strict `CNAME`/`DNAME` chain-depth and query-restart caps on all enterprise recursive DNS resolvers.'), ('authoritative_zones_forbid_dname_loops_and_cross_org_subtree_aliases', 'Authoritative DNS zones forbid self-referencing `DNAME` loops and never point enterprise `DNAME` targets at unowned external third-party domains', 'CRITICAL', 25, 'Audit authoritative DNS zones to eliminate `DNAME` loops and remove any `DNAME` pointing to external third-party domains.'), ('dnssec_signed_dname_zones_validate_synthesized_cname_rrsigs', 'DNSSEC-signed zones using `DNAME` properly sign the `DNAME` RRset (allowing validators to verify synthesized `CNAME` records per `RFC 6672` Sec 5.3)', 'HIGH', 20, 'Verify DNSSEC signing and validation for all zones containing `DNAME` records per `RFC 6672` Section 5.3.'), ('dname_max_255_octet_label_overflow_handled_with_yxdomain_safely', 'Authoritative and recursive DNS software is patched to return `YXDOMAIN` (`RCODE 6`) cleanly when `DNAME` synthesis exceeds the 255-octet DNS name limit', 'HIGH', 15, 'Keep DNS resolver/authoritative software patched for `RFC 6672` `YXDOMAIN` 255-octet overflow safety.'), ('excessive_dname_chain_aborts_and_yxdomain_bursts_logged_siem', 'Resolver `CNAME`/`DNAME` chain-limit aborts and `YXDOMAIN` (`RCODE 6`) flood bursts stream telemetry to SIEM/SOC', 'MEDIUM', 15, 'Export DNS `DNAME` chain-depth abort counters and `YXDOMAIN` spike alerts to SIEM.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-dns-dname-01', 'platform': 'bind9-unbound-infoblox-powerdns-knot-windows-dns', 'cidr': '198.51.100.332/32', 'resolver_cname_dname_chain_depth_and_query_restarts_capped': True, 'authoritative_zones_forbid_dname_loops_and_cross_org_subtree_aliases': True, 'dnssec_signed_dname_zones_validate_synthesized_cname_rrsigs': True, 'dname_max_255_octet_label_overflow_handled_with_yxdomain_safely': True, 'excessive_dname_chain_aborts_and_yxdomain_bursts_logged_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dns-dname-rfc6672-loop-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('dns_servers') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_dns_dname_rfc6672_subtree_loop_amp_fw_auditor',
        "title": 'Enterprise DNS DNAME (RFC 6672) Subtree-Redirection Loop & Synthesis Amplification Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dns-dname-rfc6672-loop-sec/audit")
async def api_audit_fwv123b(request: Request) -> Dict[str, Any]:
    """Run Enterprise DNS DNAME (RFC 6672) Subtree-Redirection Loop & Synthesis Amplification Guard audit."""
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

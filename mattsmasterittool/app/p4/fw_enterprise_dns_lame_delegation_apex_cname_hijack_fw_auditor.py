"""Enterprise DNS Lame-Delegation (RFC 1034) & Zone-Apex CNAME/ANAME Subdomain-Hijack Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_DNS_LAME_DELEGATION_HIJACK_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/IEEE/IEC/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 1034 / RFC 1035 (Domain Names - Delegation & NS/Glue Consistency)', 'RFC 9460 (SVCB/HTTPS Zone-Apex AliasMode Replacing Non-Standard Apex CNAME)', 'CISA / OWASP Subdomain Takeover & Lame-NS Delegation Prevention', 'NIST SP 800-53 SC-20 / CM-8']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('zero_lame_or_dangling_ns_delegations_across_all_child_zones', 'Automated DNS audits verify every delegated child `NS` record resolves to an active, authoritative nameserver owned by the enterprise (zero lame or expired third-party NS takeovers)', 'CRITICAL', 25, 'Remove all lame, decommissioned, or unowned child `NS` delegations immediately before releasing cloud DNS zones.'), ('parent_zone_ns_and_glue_records_strictly_match_child_apex_ns', "Parent-zone `NS` sets and in-bailiwick `A`/`AAAA` glue records match every child zone's authoritative apex `NS` records without stale or orphaned nameservers", 'CRITICAL', 25, 'Reconcile parent registrar/parent-zone `NS` and glue records against authoritative child zone `NS` sets.'), ('zone_apex_uses_rfc9460_https_alias_or_provider_aname_never_raw_cname', 'Zone apexes use standards-compliant `ALIAS`/`ANAME` flattening or `RFC 9460` `HTTPS`/`SVCB` AliasMode (never invalid raw apex `CNAME` records that break `SOA`/`NS`/`MX`/`TXT`)', 'HIGH', 20, 'Use provider `ALIAS`/flattening or `RFC 9460` `HTTPS` AliasMode at zone apexes and preserve valid `SOA`/`NS`/`MX`/`DMARC` records.'), ('cloud_dns_decommission_runbook_purges_parent_ns_before_zone_delete', 'Infrastructure-as-Code (`Terraform`/CI) enforces removing parent `NS` and `DS` records before deleting any cloud-hosted child DNS zone', 'HIGH', 15, 'Enforce a strict decommission order in IaC: delete parent `NS`/`DS` records and wait for TTL expiry before deleting child zones.'), ('continuous_lame_delegation_and_nxdomain_ns_drift_alerted_siem', 'Continuous external DNS monitors detect `SERVFAIL`/`REFUSED` lame delegations or unexpected `NS` changes and alert SIEM/SOC immediately', 'MEDIUM', 15, 'Run continuous lame-delegation and `NS`-change monitoring with P1 SIEM alerts.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'edge-dns-delegation-01', 'platform': 'route53-cloudflare-infoblox-bind9-azure-dns-f5-gtm', 'cidr': '203.0.113.313/32', 'zero_lame_or_dangling_ns_delegations_across_all_child_zones': True, 'parent_zone_ns_and_glue_records_strictly_match_child_apex_ns': True, 'zone_apex_uses_rfc9460_https_alias_or_provider_aname_never_raw_cname': True, 'cloud_dns_decommission_runbook_purges_parent_ns_before_zone_delete': True, 'continuous_lame_delegation_and_nxdomain_ns_drift_alerted_siem': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for dns-lame-delegation-hijack-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get('authoritative_dns_zones') or data.get("items") or [_DEFAULT_ITEM]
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
        "module": 'fw_enterprise_dns_lame_delegation_apex_cname_hijack_fw_auditor',
        "title": 'Enterprise DNS Lame-Delegation (RFC 1034) & Zone-Apex CNAME/ANAME Subdomain-Hijack Guard',
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/dns-lame-delegation-hijack-sec/audit")
async def api_audit_fwv121c(request: Request) -> Dict[str, Any]:
    """Run Enterprise DNS Lame-Delegation (RFC 1034) & Zone-Apex CNAME/ANAME Subdomain-Hijack Guard audit."""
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

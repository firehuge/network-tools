"""Enterprise EIGRP (RFC 7868) Named-Mode HMAC-SHA-256 Auth, Stub-Router Scope & SIA-DoS Guard."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request

router = APIRouter()

COLS_EIGRP_RFC7868_HMAC_STUB_SIA_SEC = [
    ("status", "Overall posture status (PASS, WARN, FAIL)", "enum"),
    ("score", "Weighted compliance score (0-100)", "int"),
    ("audited_count", "Number of audited targets", "int"),
    ("critical_findings", "Count of CRITICAL severity findings", "int"),
    ("high_findings", "Count of HIGH severity findings", "int"),
    ("findings", "Detailed list of failed control findings", "list"),
    ("standards", "Applicable RFC / IEEE / NIST standards", "list"),
]

_CHECKS: list[tuple[str, str, str, int, str]] = [('named_mode_hmac_sha256_auth_enforced', 'All EIGRP (IP proto 88) adjacencies run Named Mode with HMAC-SHA-256 cryptographic authentication (legacy MD5 and unauthenticated banned)', 'CRITICAL', 25, 'Migrate EIGRP autonomous systems to Named Mode with `authentication mode hmac-sha-256` on every active neighbor interface.'), ('passive_interface_default_and_proto_88_edge_acl', 'EIGRP configures `passive-interface default` globally and drops IP protocol 88 (224.0.0.10 / ff02::a) on all host-facing and untrusted SVIs', 'CRITICAL', 25, 'Enable `af-interface default` -> `passive-interface` and permit EIGRP only on explicit router-to-router point-to-point links.'), ('eigrp_stub_enabled_on_branch_and_spoke_routers', 'Branch, spoke, and access-layer EIGRP routers enforce `eigrp stub connected summary` to bound DUAL query domains and prevent SIA DoS', 'HIGH', 20, 'Configure EIGRP stub mode on all non-transit spoke routers so route flaps cannot cascade Stuck-in-Active (SIA) resets into core.'), ('inbound_outbound_prefix_list_and_max_prefix_cap', 'Every EIGRP neighbor enforces explicit prefix-list distribute filters and `maximum-prefix` ceilings to block route-injection hijacks', 'HIGH', 15, 'Apply inbound/outbound prefix-list filters and `maximum-prefix` thresholds on all cross-campus and WAN EIGRP peerings.'), ('eigrp_auth_fail_and_sia_reset_siem_alerts', 'EIGRP HMAC authentication failures, SIA-Query/SIA-Reply timeouts, and neighbor-change flaps stream alerts to central SIEM', 'MEDIUM', 15, 'Forward EIGRP neighbor-down, auth-failure, and SIA-reset syslogs to NOC/SIEM for rapid routing-control-plane response.')]

_DEFAULT_ITEM: dict[str, Any] = {'name': 'campus-eigrp-core-01', 'platform': 'iosxe-nxos-eigrp-named', 'cidr': '198.51.100.195/32', 'named_mode_hmac_sha256_auth_enforced': True, 'passive_interface_default_and_proto_88_edge_acl': True, 'eigrp_stub_enabled_on_branch_and_spoke_routers': True, 'inbound_outbound_prefix_list_and_max_prefix_cap': True, 'eigrp_auth_fail_and_sia_reset_siem_alerts': True}

_STANDARDS: list[str] = ['RFC 7868 (EIGRP)', 'NIST SP 800-53 SC-7', 'NIST SP 800-53 SC-23', 'DISA Router STIG']


def evaluate_posture(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate enterprise network security posture deterministically."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("eigrp_routers")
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


@router.post("/api/v1/network/eigrp-rfc7868-hmac-stub-sia-sec/audit")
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

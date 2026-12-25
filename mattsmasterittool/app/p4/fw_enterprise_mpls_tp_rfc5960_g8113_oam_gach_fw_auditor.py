"""Enterprise MPLS-TP (RFC 5960 / ITU-T G.8113.1) G-ACh OAM Channel, Linear Protection & Label-Spoof Guard."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from fastapi import APIRouter, Request

router = APIRouter()

COLS_MPLS_TP_G8113_OAM_GACH_SEC: List[Tuple[str, str, str]] = [
    ("status", "Audit execution status (ok)", "text"),
    ("audited_count", "Number of evaluated devices/domains", "int"),
    ("passing_count", "Number of compliant devices/domains (score >= 85)", "int"),
    ("failing_count", "Number of non-compliant devices/domains (score < 85)", "int"),
    ("average_score", "Mean compliance score across evaluated items (0-100)", "num"),
    ("standards", "Mapped RFC/ITU-T/NIST standards", "list"),
    ("findings", "Per-item compliance scores and failed controls", "list"),
]

_STANDARDS: List[str] = ['RFC 5960 (MPLS-TP)', 'RFC 5586 (G-ACh)', 'RFC 6378 (PSC)', 'ITU-T G.8113.1']

_CHECKS: List[Tuple[str, str, str, int, str]] = [('gal_label_13_and_gach_blocked_on_untrusted_uni_ports', 'Untrusted customer UNI ports drop MPLS-TP Generic Associated Channel Label (GAL=13) and G-ACh OAM packets at ingress', 'CRITICAL', 25, 'Drop GAL label 13 and unauthorized MPLS-TP labels on every customer-facing UNI to block forged OAM/PSC injection.'), ('psc_rfc6378_linear_protection_switch_rbac_and_locked', 'MPLS-TP PSC (RFC 6378) Forced-Switch / Lockout-of-Protection overrides require TACACS+ authorization and ignore untrusted NNI peers', 'CRITICAL', 25, 'Validate PSC protection-switching PDUs against static LSP MEP-IDs and gate manual/forced switchover behind AAA RBAC.'), ('static_bidirectional_co_routed_lsp_labels_pinned', 'Bidirectional co-routed MPLS-TP LSPs enforce static label ranges isolated from dynamic LDP/RSVP-TE label spaces', 'HIGH', 20, 'Partition static MPLS-TP label pools from dynamic MPLS pools and enforce strict ingress label-range ACLs at NNI borders.'), ('cc_cv_oam_mismatch_and_ais_lck_copp_rate_limited', 'Control-Plane Policing (CoPP) rate-limits MPLS-TP CC/CV, AIS, LCK, and RDI OAM PDUs to prevent false failover or CPU DoS', 'HIGH', 15, 'Apply hardware CoPP limits to G-ACh OAM traffic and enforce strict MEP-ID Continuity-Check / Connectivity-Verification matching.'), ('mpls_tp_misconnectivity_and_psc_switch_siem_alerts', 'MPLS-TP misconnectivity (dMismerge/dUnexpectedMEP) defects and PSC protection switchovers stream alerts to SIEM/NOC', 'MEDIUM', 15, 'Export MPLS-TP OAM defect traps and PSC state transitions to SIEM for immediate transport-plane tampering visibility.')]

_DEFAULT_ITEM: Dict[str, Any] = {'name': 'core-mplstp-pe-01', 'platform': 'iosxr-junos-nokia-mplstp', 'cidr': '192.0.2.240/32', 'gal_label_13_and_gach_blocked_on_untrusted_uni_ports': True, 'psc_rfc6378_linear_protection_switch_rbac_and_locked': True, 'static_bidirectional_co_routed_lsp_labels_pinned': True, 'cc_cv_oam_mismatch_and_ais_lck_copp_rate_limited': True, 'mpls_tp_misconnectivity_and_psc_switch_siem_alerts': True}


def evaluate_posture(payload: Dict[str, Any] | None = None) -> Dict[str, Any]:
    """Evaluate enterprise network/firewall control posture for mpls-tp-g8113-oam-gach-sec."""
    data = payload if isinstance(payload, dict) else {}
    raw_items = data.get("mpls_tp_nodes") or data.get("items") or [_DEFAULT_ITEM]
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
        "module": "fw_enterprise_mpls_tp_rfc5960_g8113_oam_gach_fw_auditor",
        "title": "Enterprise MPLS-TP (RFC 5960 / ITU-T G.8113.1) G-ACh OAM Channel, Linear Protection & Label-Spoof Guard",
        "audited_count": count,
        "passing_count": passing,
        "failing_count": count - passing,
        "average_score": avg,
        "standards": list(_STANDARDS),
        "findings": results,
    }


@router.post("/api/v1/network/mpls-tp-g8113-oam-gach-sec/audit")
async def api_audit_fwv92a(request: Request) -> Dict[str, Any]:
    """Run Enterprise MPLS-TP (RFC 5960 / ITU-T G.8113.1) G-ACh OAM Channel, Linear Protection & Label-Spoof Guard audit."""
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

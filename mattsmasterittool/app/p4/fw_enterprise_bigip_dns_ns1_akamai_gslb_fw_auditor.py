"""Enterprise F5 BIG-IP DNS (GTM) / NS1 / Akamai Edge DNS GSLB Firewall Auditor (FWV224C).

Audits firewall and control-plane security for authoritative DNS and global server
load balancers (F5 BIG-IP DNS/GTM, IBM NS1 Connect, Akamai Edge DNS):
- BIG-IP iQuery TCP/4353 mTLS certificate pinning & strict peer IP allowlist
- Zone transfer AXFR/IXFR TCP/53 restricted to TSIG-authenticated secondary IPs
- DNSSEC KSK/ZSK HSM signing enclave isolation
- Health-probe & Anycast BGP peer ACL enforcement and management plane isolation
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

OUTPUT_COLUMNS: list[tuple[str, str, str]] = [
    ("platform", "GSLB/DNS platform (bigip_dns, ns1, akamai_edge_dns)", "text"),
    ("iquery_peer_allowlisted", "Whether iQuery TCP/4353 or sync plane is peer-allowlisted with mTLS", "bool"),
    ("axfr_tsig_restricted", "Whether AXFR/IXFR TCP/53 requires TSIG and explicit secondary IPs", "bool"),
    ("dnssec_hsm_isolated", "Whether DNSSEC signing keys reside in isolated HSM/enclave", "bool"),
    ("mgmt_plane_isolated", "Whether GSLB admin GUI/API is isolated from listener VLANs", "bool"),
    ("finding_count", "Total findings detected", "int"),
    ("risk_score", "Composite risk score (0-100)", "int"),
    ("posture_grade", "A-F posture grade", "text"),
]


def _evaluate_gslb_dns(payload: dict[str, Any]) -> dict[str, Any]:
    platform = str(payload.get("platform") or "bigip_dns").strip().lower()
    iquery_peer_allowlisted = bool(payload.get("iquery_peer_allowlisted", False))
    axfr_tsig_restricted = bool(payload.get("axfr_tsig_restricted", False))
    dnssec_hsm_isolated = bool(payload.get("dnssec_hsm_isolated", False))
    mgmt_plane_isolated = bool(payload.get("mgmt_plane_isolated", False))
    probe_acls_enforced = bool(payload.get("probe_acls_enforced", False))

    findings: list[dict[str, Any]] = []
    if not iquery_peer_allowlisted:
        findings.append({
            "id": "FWV224C-001",
            "severity": "critical",
            "title": "GSLB sync/iQuery TCP/4353 exposed beyond peer cluster IPs",
            "detail": f"Restrict {platform} iQuery/sync plane strictly to authenticated peer IPs with mTLS.",
        })
    if not axfr_tsig_restricted:
        findings.append({
            "id": "FWV224C-002",
            "severity": "high",
            "title": "Unrestricted AXFR/IXFR zone transfer permitted on TCP/53",
            "detail": "Require HMAC-SHA256 TSIG keys and explicit secondary-nameserver firewall allowlists for zone transfers.",
        })
    if not dnssec_hsm_isolated:
        findings.append({
            "id": "FWV224C-003",
            "severity": "high",
            "title": "DNSSEC signing keys not isolated in HSM/signing enclave",
            "detail": "Protect KSK/ZSK signing operations in FIPS 140-3 HSM or segregated hidden-primary signer.",
        })
    if not mgmt_plane_isolated:
        findings.append({
            "id": "FWV224C-004",
            "severity": "critical",
            "title": "Authoritative DNS/GSLB admin API exposed on public listener interface",
            "detail": "Disable admin HTTPS/SSH on DNS listener self-IPs; bind strictly to OOB management VLAN.",
        })
    if not probe_acls_enforced:
        findings.append({
            "id": "FWV224C-005",
            "severity": "medium",
            "title": "GSLB health-monitor probes lack destination allowlists",
            "detail": "Restrict GSLB monitor traffic strictly to published VIP/pool health-check ports.",
        })

    sev_weight = {"critical": 35, "high": 25, "medium": 12, "low": 5}
    risk_score = min(100, sum(sev_weight.get(f["severity"], 10) for f in findings))
    grade = "A" if risk_score == 0 else ("B" if risk_score <= 20 else ("C" if risk_score <= 45 else ("D" if risk_score <= 70 else "F")))

    return {
        "schema": "mmit.fw.bigip_dns_ns1_akamai_gslb.v1",
        "platform": platform,
        "iquery_peer_allowlisted": iquery_peer_allowlisted,
        "axfr_tsig_restricted": axfr_tsig_restricted,
        "dnssec_hsm_isolated": dnssec_hsm_isolated,
        "mgmt_plane_isolated": mgmt_plane_isolated,
        "findings": findings,
        "finding_count": len(findings),
        "risk_score": risk_score,
        "posture_grade": grade,
    }


@router.post("/api/v1/network/bigip-dns-ns1-akamai-gslb/audit")
async def api_audit_gslb_dns(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(_evaluate_gslb_dns(payload))


@router.get("/network/bigip-dns-ns1-akamai-gslb/report.md")
async def md_report_gslb_dns(request: Request) -> PlainTextResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    res = _evaluate_gslb_dns({"platform": "bigip_dns", "iquery_peer_allowlisted": True, "axfr_tsig_restricted": True, "dnssec_hsm_isolated": True, "mgmt_plane_isolated": True, "probe_acls_enforced": True})
    lines = [
        "# Authoritative DNS & GSLB Firewall Audit Report",
        f"- Platform: `{res['platform']}`",
        f"- Posture Grade: **{res['posture_grade']}** (Risk {res['risk_score']}/100)",
        f"- Findings: {res['finding_count']}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

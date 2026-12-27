"""Quay, OCI Registry v2 5000, Cosign & Sigstore Rekor Supply-Chain FW Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-190 Container Security, SLSA v1.0, EO 14028 Supply Chain.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_QUAY_COSIGN_REKOR_NOTATION_OCI_SUPPLYCHAIN_FW_SEC = [
    ("score", "Audit posture score (0-100)", "int"),
    ("grade", "Letter grade (A-F)", "text"),
    ("finding_count", "Total findings detected", "int"),
    ("critical_count", "Critical findings count", "int"),
    ("high_count", "High findings count", "int"),
    ("findings", "Detailed findings list", "list"),
    ("remediation_cli", "Vendor-neutral CLI remediation lines", "list"),
    ("standards", "Compliance standards referenced", "text"),
    ("audited_at", "UTC ISO-8601 audit timestamp", "datetime"),
]

_CHECKS = [('OCIS-01', 'Unauthenticated Docker Registry v2 TCP 5000 Exposed Broadly', 'critical', 'Restrict TCP 5000 strictly to internal CI/K8s puller subnets behind TLS + token/mTLS auth.'), ('OCIS-02', 'Container Runtime Permitted Unfiltered Pulls From Any Public Registry', 'critical', 'Block direct WAN pulls from K8s worker nodes; force all image pulls through vetted internal mirror/Quay.'), ('OCIS-03', 'Red Hat Quay Superuser / Config UI Exposed Outside OOB Management', 'high', 'Restrict Quay superuser/config endpoints to OOB management bastions over TLS.'), ('OCIS-04', 'Plaintext HTTP Registry Mirror Traffic Permitted Across Zones', 'high', 'Disable insecure HTTP registry ports and require TLS 1.2+ with pinned CA certificates.'), ('OCIS-05', 'Signing/Attestation Egress (Rekor/Fulcio) Unrestricted Any-Destination', 'medium', 'Scope Cosign/Notation transparency-log egress strictly to approved internal or Rekor HTTPS endpoints.'), ('OCIS-06', 'OCI Supply-Chain Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all registry and supply-chain allow/deny firewall policies.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*tcp-5000.*action\\s+allow', re.I)),
    (1, re.compile('from\\s+k8s-workers\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*quay-admin.*action\\s+allow', re.I)),
    (3, re.compile('service\\s+tcp-5000(?!-tls|-mtls)\\s+action\\s+allow', re.I)),
    (4, re.compile('from\\s+signer-zone\\s+to\\s+untrust.*destination\\s+any\\s+service\\s+any\\s+action\\s+allow', re.I)),
    (5, re.compile('action\\s+allow(?!.*log-end\\s+yes)', re.I)),
]


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit firewall configuration text."""
    text = (config_text or "").strip()
    findings = []
    remediation = []
    lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    for idx, pat in _BAD_PATTERNS:
        cid, name, sev, fix = _CHECKS[idx]
        matched = [ln for ln in lines if pat.search(ln)]
        if matched:
            findings.append({
                "id": cid,
                "title": name,
                "severity": sev,
                "matched_lines": matched[:5],
                "recommendation": fix,
            })
            remediation.append(f"# {cid} ({sev.upper()}): {fix}")

    penalties = {"critical": 25, "high": 15, "medium": 8, "low": 4}
    score = max(0, 100 - sum(penalties.get(f["severity"], 5) for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "critical_count": sum(1 for f in findings if f["severity"] == "critical"),
        "high_count": sum(1 for f in findings if f["severity"] == "high"),
        "findings": findings,
        "remediation_cli": remediation,
        "standards": "NIST SP 800-190 Container Security, SLSA v1.0, EO 14028 Supply Chain",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/quay-cosign-rekor-notation-oci-supplychain-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Quay, OCI Registry v2 5000, Cosign & Sigstore Rekor Supply-Chain FW Auditor")
    esc_std = html.escape("NIST SP 800-190 Container Security, SLSA v1.0, EO 14028 Supply Chain")
    body = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1><p>Standards: {esc_std}</p>"
        "<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th><th scope=\"col\">Severity</th></tr></thead><tbody>"
        + "".join(
            f"<tr><th scope=\"row\">{html.escape(c[0])}</th><td>{html.escape(c[1])}</td><td>{html.escape(c[2])}</td></tr>"
            for c in _CHECKS
        )
        + "</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/quay-cosign-rekor-notation-oci-supplychain-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Quay, OCI Registry v2 5000, Cosign & Sigstore Rekor Supply-Chain FW Auditor", "", "Standards: NIST SP 800-190 Container Security, SLSA v1.0, EO 14028 Supply Chain", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/quay-cosign-rekor-notation-oci-supplychain-fw-sec/audit")
async def api_audit(request: Request):
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    cfg = str(payload.get("config_text") or payload.get("config") or "")
    return JSONResponse(evaluate_config(cfg))


def register(app, T=None):
    app.include_router(router)

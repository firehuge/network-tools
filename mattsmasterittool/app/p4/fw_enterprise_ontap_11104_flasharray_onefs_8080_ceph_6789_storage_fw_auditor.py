"""NetApp ONTAP 11104, Pure FlashArray, OneFS 8080 & Ceph 6789 Storage-Mgmt FW Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 CP-9/SC-7/AC-4, NIST SP 800-209 Storage Security, CISA Ransomware Guide.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_ONTAP11104_FLASHARRAY_ONEFS8080_CEPH6789_STORAGE_FW_SEC = [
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

_CHECKS = [('STOR-01', 'NetApp ONTAP SnapMirror TCP 11104-11105 Exposed Outside Peer Clusters', 'critical', 'Restrict SnapMirror TCP 11104-11105 strictly to intercluster peer LIF host IPs with TLS encryption.'), ('STOR-02', 'Dell PowerScale OneFS Admin API TCP 8080 Exposed to User/WAN Zones', 'critical', 'Restrict OneFS TCP 8080 and Pure FlashArray REST 443 exclusively to OOB storage-admin bastions.'), ('STOR-03', 'Ceph MON TCP 3300/6789 Exposed Outside Dedicated Storage Network', 'critical', 'Isolate Ceph MON/OSD cluster ports (3300, 6789, 6800-7300) onto non-routable storage VLANs.'), ('STOR-04', 'Storage Management Plane Permitted Direct Outbound Internet Egress', 'high', 'Deny direct outbound WAN egress from storage controllers; proxy AutoSupport/CallHome via vetted relay.'), ('STOR-05', 'Unrestricted Any-Service Access Into Storage Management Subnet', 'high', 'Eliminate service any rules into storage-mgmt subnets; allow explicit HTTPS 443/SSH 22 from OOB only.'), ('STOR-06', 'Storage Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all storage-management allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:11104|11105).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*8080.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:3300|6789).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+storage-mgmt\\s+to\\s+untrust.*action\\s+allow', re.I)),
    (4, re.compile('to\\s+storage-mgmt.*service\\s+any\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 CP-9/SC-7/AC-4, NIST SP 800-209 Storage Security, CISA Ransomware Guide",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/ontap11104-flasharray-onefs8080-ceph6789-storage-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("NetApp ONTAP 11104, Pure FlashArray, OneFS 8080 & Ceph 6789 Storage-Mgmt FW Auditor")
    esc_std = html.escape("NIST SP 800-53 CP-9/SC-7/AC-4, NIST SP 800-209 Storage Security, CISA Ransomware Guide")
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


@router.get("/network/ontap11104-flasharray-onefs8080-ceph6789-storage-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# NetApp ONTAP 11104, Pure FlashArray, OneFS 8080 & Ceph 6789 Storage-Mgmt FW Auditor", "", "Standards: NIST SP 800-53 CP-9/SC-7/AC-4, NIST SP 800-209 Storage Security, CISA Ransomware Guide", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/ontap11104-flasharray-onefs8080-ceph6789-storage-fw-sec/audit")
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

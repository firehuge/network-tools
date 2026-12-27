"""GlusterFS 24007, Lustre 988 & IBM Spectrum Scale GPFS 1191 Parallel-FS FW Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/SC-8/AC-4, NIST SP 800-209 Storage Security.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_GLUSTER24007_LUSTRE988_GPFS1191_PARALLEL_FS_FW_SEC = [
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

_CHECKS = [('PFS-01', 'GlusterFS Daemon TCP 24007-24008 Exposed Outside Storage Peers', 'critical', 'Restrict GlusterFS 24007-24008 and brick ports 49152+ strictly to peer cluster and authorized client IPs with TLS.'), ('PFS-02', 'Lustre LNet TCP 988 Exposed to Corporate/User or WAN Subnets', 'critical', 'Isolate Lustre LNet TCP 988 strictly within dedicated non-routable HPC storage fabric VLANs.'), ('PFS-03', 'IBM GPFS / Spectrum Scale TCP 1191 Exposed Broadly', 'critical', 'Restrict GPFS TCP 1191 strictly to cluster member nodes with mutual authentication enabled.'), ('PFS-04', 'Parallel-Filesystem Nodes Permitted Direct Outbound Internet', 'high', 'Deny all direct outbound WAN egress from GlusterFS/Lustre/GPFS storage servers.'), ('PFS-05', 'Unencrypted Parallel-FS Control Traffic Permitted Cross-Zone', 'high', 'Require TLS/IPsec on any routed cross-zone parallel-filesystem management traffic.'), ('PFS-06', 'Parallel-FS Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all parallel-filesystem allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:24007|24008).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*tcp-988.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*1191.*action\\s+allow', re.I)),
    (3, re.compile('from\\s+pfs-zone\\s+to\\s+untrust.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-(?:24007|988|1191)(?!-tls|-mtls)\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 SC-7/SC-8/AC-4, NIST SP 800-209 Storage Security",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/gluster24007-lustre988-gpfs1191-parallel-fs-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("GlusterFS 24007, Lustre 988 & IBM Spectrum Scale GPFS 1191 Parallel-FS FW Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7/SC-8/AC-4, NIST SP 800-209 Storage Security")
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


@router.get("/network/gluster24007-lustre988-gpfs1191-parallel-fs-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# GlusterFS 24007, Lustre 988 & IBM Spectrum Scale GPFS 1191 Parallel-FS FW Auditor", "", "Standards: NIST SP 800-53 SC-7/SC-8/AC-4, NIST SP 800-209 Storage Security", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/gluster24007-lustre988-gpfs1191-parallel-fs-fw-sec/audit")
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

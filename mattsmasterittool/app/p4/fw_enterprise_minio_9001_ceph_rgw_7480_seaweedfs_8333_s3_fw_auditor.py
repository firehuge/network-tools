"""MinIO 9000-9001, Ceph RGW 7480 & SeaweedFS 8333 On-Prem S3 Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/SC-8/AC-4, NIST SP 800-209 Storage Security, CIS Object Storage.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_MINIO9001_CEPHRGW7480_SEAWEEDFS8333_S3_FW_SEC = [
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

_CHECKS = [('S3FW-01', 'MinIO Admin Console TCP 9001 Exposed to Untrusted or User VLANs', 'critical', 'Restrict MinIO Console TCP 9001 strictly to OOB storage-admin bastions over TLS 1.2+.'), ('S3FW-02', 'Ceph RADOS Gateway TCP 7480 Exposed Without TLS / Broad Source', 'critical', 'Front Ceph RGW with TLS termination (HTTPS 443) and restrict backend TCP 7480 to load balancers only.'), ('S3FW-03', 'SeaweedFS Master 9333 / Volume 8080 / S3 8333 Exposed Broadly', 'critical', 'Isolate SeaweedFS internal Master/Volume ports to storage-cluster peers and restrict S3 8333 to app tiers.'), ('S3FW-04', 'Object-Store Nodes Permitted Unrestricted Outbound Internet', 'high', 'Deny arbitrary outbound WAN egress from MinIO/RGW/SeaweedFS nodes to prevent SSRF/exfil.'), ('S3FW-05', 'Cleartext HTTP S3 API Traffic Permitted Across Trust Zones', 'high', 'Enforce TLS 1.2+ on all cross-zone S3 API endpoints and block plaintext TCP 9000/7480.'), ('S3FW-06', 'Object-Storage Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all on-prem S3 allow and deny firewall policies.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*9001.*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*7480.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:8333|9333).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+objstore-zone\\s+to\\s+untrust.*action\\s+allow', re.I)),
    (4, re.compile('service\\s+tcp-(?:9000|7480|8333)(?!-tls|-mtls)\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 SC-7/SC-8/AC-4, NIST SP 800-209 Storage Security, CIS Object Storage",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/minio9001-cephrgw7480-seaweedfs8333-s3-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("MinIO 9000-9001, Ceph RGW 7480 & SeaweedFS 8333 On-Prem S3 Firewall Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7/SC-8/AC-4, NIST SP 800-209 Storage Security, CIS Object Storage")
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


@router.get("/network/minio9001-cephrgw7480-seaweedfs8333-s3-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# MinIO 9000-9001, Ceph RGW 7480 & SeaweedFS 8333 On-Prem S3 Firewall Auditor", "", "Standards: NIST SP 800-53 SC-7/SC-8/AC-4, NIST SP 800-209 Storage Security, CIS Object Storage", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/minio9001-cephrgw7480-seaweedfs8333-s3-fw-sec/audit")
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

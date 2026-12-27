"""Kopia, Restic-REST 8000, BorgBackup & Proxmox-Backup-Server 8007 Vault FW Auditor.

Evaluates enterprise firewall rulebases for Kopia, Restic-REST 8000, BorgBackup & Proxmox-Backup-Server 8007 Vault FW Auditor exposure,
lateral-movement segmentation, egress scoping, TLS/mTLS enforcement, and
session-end logging hygiene.
"""
from __future__ import annotations

import html
import re
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV179B"
PAGE_TITLE = "Kopia, Restic-REST 8000, BorgBackup & Proxmox-Backup-Server 8007 Vault FW Auditor"
STANDARDS = "NIST SP 800-53 CP-9/SC-7/AC-4, CISA Ransomware Readiness Guide, ISO 27001 A.8.13"

COLS_KOPIA_RESTIC_BORG_PBS8007_BACKUP_VAULT_FW_SEC = [
    ("device", "Target Firewall / Policy Name", "text"),
    ("total_checks", "Total Policy Checks Evaluated", "int"),
    ("failed_checks", "Failed Policy Checks", "int"),
    ("score", "Compliance Posture Score (0-100)", "int"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Detailed Policy Findings", "list"),
]

_CHECKS = [('BKVT-01', 'Proxmox Backup Server TCP 8007 Exposed to Untrusted WAN or User VLANs', 'critical', 'Isolate PBS TCP 8007 strictly to OOB management and hypervisor backup-network VLANs.'), ('BKVT-02', 'Kopia / Restic-REST 8000 Repository Server Exposed Beyond Backup Clients', 'critical', 'Restrict Kopia and Restic-REST TCP 8000 exclusively to append-only backup client /32 IPs over mTLS.'), ('BKVT-03', 'BorgBackup SSH Repository Permitted Broad Lateral Access from Prod Servers', 'high', 'Enforce forced-command append-only Borg SSH keys and restrict TCP 22 to dedicated backup proxies.'), ('BKVT-04', 'Immutable Backup-Vault Subnet Permitted Unrestricted Outbound Internet Egress', 'critical', 'Air-gap backup-vault outbound WAN; permit only explicit WORM/S3 Object-Lock offsite sync endpoints.'), ('BKVT-05', 'Unencrypted Cleartext Backup Replication Permitted Across Trust Zones', 'high', 'Block plaintext HTTP/rsync backup replication; require TLS 1.2+/SSH encryption.'), ('BKVT-06', 'Backup-Vault Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all immutable backup-vault allow and deny firewall rules.')]

_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:pbs-8007|tcp-8007|proxmox-backup).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:kopia|restic-rest|tcp-8000).*action\\s+allow', re.I)),
    (2, re.compile('from\\s+(?:any|app-tier|user-vlan)\\s+to\\s+backup-vault.*(?:borg|tcp-22).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+(?:backup-vault|pbs-vlan)\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
    (4, re.compile('(?:restic-http|kopia-plain|rsync-873).*action\\s+allow', re.I)),
    (5, re.compile('(?:kopia|restic|borg|pbs-8007).*log-end\\s+no', re.I)),
]


def audit_policy(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = payload if isinstance(payload, dict) else {}
    device = str(cfg.get("device") or "edge-fw-01").strip()
    config_text = str(cfg.get("config_text") or "")
    lines = [ln.strip() for ln in config_text.splitlines() if ln.strip()]

    findings: list[dict[str, str]] = []
    seen: set[int] = set()
    for line in lines:
        for idx, pat in _PATTERNS:
            if idx not in seen and pat.search(line):
                seen.add(idx)
                cid, title, sev, rem = _CHECKS[idx]
                findings.append({
                    "id": cid,
                    "title": title,
                    "severity": sev,
                    "evidence": line[:200],
                    "remediation": rem,
                })

    total = len(_CHECKS)
    failed = len(findings)
    score = max(0, int(round(((total - failed) / total) * 100))) if total else 100
    sevs = {f["severity"] for f in findings}
    if "critical" in sevs or "high" in sevs:
        status = "fail"
    elif "medium" in sevs:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "device": device,
        "total_checks": total,
        "failed_checks": failed,
        "score": score,
        "status": status,
        "findings": findings,
    }


@router.get("/network/kopia-restic-borg-pbs8007-backup-vault-fw-sec", response_class=HTMLResponse)
async def page(request: Request) -> HTMLResponse:
    esc_title = html.escape(PAGE_TITLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(c[0])}</th>"
        f"<td>{html.escape(c[1])}</td>"
        f"<td>{html.escape(c[2])}</td>"
        f"<td>{html.escape(c[3])}</td></tr>"
        for c in _CHECKS
    )
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1>"
        f"<p>Standards: {html.escape(STANDARDS)}</p>"
        f"<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th>"
        f"<th scope=\"col\">Severity</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"<p><a href=\"/network/kopia-restic-borg-pbs8007-backup-vault-fw-sec/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/kopia-restic-borg-pbs8007-backup-vault-fw-sec/export.md", response_class=PlainTextResponse)
async def export_md() -> PlainTextResponse:
    lines = [
        f"# {PAGE_TITLE}",
        "",
        f"Standards: {STANDARDS}",
        "",
        "| ID | Check | Severity |",
        "| --- | --- | --- |",
    ]
    for cid, title, sev, _rem in _CHECKS:
        lines.append(f"| {cid} | {title} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/kopia-restic-borg-pbs8007-backup-vault-fw-sec/audit")
async def audit_api(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app, T=None):
    app.include_router(router)

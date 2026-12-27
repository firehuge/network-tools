"""Terraform Enterprise 8800, Ansible AWX 8043 & SaltStack 4505-4506 FW Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 CM-3/SC-7/AC-4, CISA SaltStack CVE-2020-11651 Hardening, CIS IaC.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_TERRAFORM8800_AWX8043_SALT4505_CFGMGMT_FW_SEC = [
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

_CHECKS = [('CFGM-01', 'SaltStack Master ZeroMQ TCP 4505-4506 Exposed to Untrusted Zones', 'critical', 'Restrict TCP 4505-4506 strictly to registered Salt minion subnets; never expose Salt Master to WAN/user VLANs.'), ('CFGM-02', 'Terraform Enterprise Replicated Console TCP 8800 Exposed Broadly', 'critical', 'Bind Terraform Enterprise admin console (TCP 8800) exclusively to OOB bastion hosts over TLS.'), ('CFGM-03', 'Ansible AWX / AAP Receptor TCP 8043/27199 Exposed Outside Mgmt', 'high', 'Restrict AWX web/API and Receptor mesh ports to OOB automation subnets with mTLS.'), ('CFGM-04', 'Config-Mgmt Control Plane Permitted Arbitrary Outbound Internet', 'high', 'Block unrestricted WAN egress from IaC/Salt/AWX controllers; allowlist signed provider registries only.'), ('CFGM-05', 'Unrestricted Config-Mgmt to Tier-0 AD/Database Any-Service Allow', 'high', 'Replace service any rules from automation servers with explicit SSH 22 / WinRM-HTTPS 5986 allowlists.'), ('CFGM-06', 'Config-Mgmt Firewall Rules Missing Session-End Logging', 'medium', 'Enable log-end yes on all IaC and configuration-management firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:4505|4506).*action\\s+allow', re.I)),
    (1, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*8800.*action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:8043|27199).*action\\s+allow', re.I)),
    (3, re.compile('from\\s+cfgmgmt-zone\\s+to\\s+untrust.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+cfgmgmt-zone.*service\\s+any\\s+action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 CM-3/SC-7/AC-4, CISA SaltStack CVE-2020-11651 Hardening, CIS IaC",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/terraform8800-awx8043-salt4505-cfgmgmt-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Terraform Enterprise 8800, Ansible AWX 8043 & SaltStack 4505-4506 FW Auditor")
    esc_std = html.escape("NIST SP 800-53 CM-3/SC-7/AC-4, CISA SaltStack CVE-2020-11651 Hardening, CIS IaC")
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


@router.get("/network/terraform8800-awx8043-salt4505-cfgmgmt-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Terraform Enterprise 8800, Ansible AWX 8043 & SaltStack 4505-4506 FW Auditor", "", "Standards: NIST SP 800-53 CM-3/SC-7/AC-4, CISA SaltStack CVE-2020-11651 Hardening, CIS IaC", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/terraform8800-awx8043-salt4505-cfgmgmt-fw-sec/audit")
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

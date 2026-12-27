"""FreeIPA, Samba AD DC, MIT Kerberos KDC & OpenLDAP Directory Firewall Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 IA-2/SC-7/SC-8, CIS Linux Identity & Directory Hardening.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_FREEIPA_SAMBA_AD_OPENLDAP_KDC_DIR_FW_SEC = [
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

_CHECKS = [('LDIR-01', 'Kerberos KDC TCP/UDP 88 / kpasswd 464 Exposed to Untrusted WAN', 'critical', 'Block all WAN access to Kerberos 88/464 and restrict KDC traffic strictly to domain-joined subnets.'), ('LDIR-02', 'Cleartext OpenLDAP / FreeIPA TCP 389 Permitted Cross-Zone', 'critical', 'Block cleartext LDAP 389 across zones and enforce LDAPS 636 with TLS 1.2+.'), ('LDIR-03', 'FreeIPA Web UI / Dogtag PKI Admin Exposed Beyond OOB Admins', 'critical', 'Restrict FreeIPA admin UI and Dogtag CA port 8443 strictly to OOB directory-admin bastions.'), ('LDIR-04', 'Samba AD DC / OpenLDAP Replication Exposed Outside Peer DCs', 'high', 'Restrict directory replication ports strictly to peer replica /32 host IPs.'), ('LDIR-05', 'Directory Controllers Permitted Unrestricted Outbound WAN Egress', 'high', 'Deny arbitrary outbound internet egress from FreeIPA, Samba AD DC, and OpenLDAP servers.'), ('LDIR-06', 'Directory-Services Firewall Policies Missing Session-End Logging', 'medium', 'Enable log-end yes on all directory-services allow and deny firewall rules.')]

_BAD_PATTERNS = [
    (0, re.compile('(?:from\\s+(?:untrust|any)|source\\s+any).*(?:tcp-88|udp-88|tcp-464).*action\\s+allow', re.I)),
    (1, re.compile('service\\s+tcp-389\\s+action\\s+allow', re.I)),
    (2, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*(?:freeipa-admin|dogtag-8443).*action\\s+allow', re.I)),
    (3, re.compile('(?:from\\s+(?:untrust|any|user-vlan)|source\\s+any).*ldap-repl.*action\\s+allow', re.I)),
    (4, re.compile('from\\s+dir-zone\\s+to\\s+untrust.*destination\\s+any.*action\\s+allow', re.I)),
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
        "standards": "NIST SP 800-53 IA-2/SC-7/SC-8, CIS Linux Identity & Directory Hardening",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/freeipa-samba-ad-openldap-kdc-dir-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("FreeIPA, Samba AD DC, MIT Kerberos KDC & OpenLDAP Directory Firewall Auditor")
    esc_std = html.escape("NIST SP 800-53 IA-2/SC-7/SC-8, CIS Linux Identity & Directory Hardening")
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


@router.get("/network/freeipa-samba-ad-openldap-kdc-dir-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# FreeIPA, Samba AD DC, MIT Kerberos KDC & OpenLDAP Directory Firewall Auditor", "", "Standards: NIST SP 800-53 IA-2/SC-7/SC-8, CIS Linux Identity & Directory Hardening", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/freeipa-samba-ad-openldap-kdc-dir-fw-sec/audit")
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

"""Milestone 160th: Live Zero-Key Threat-Intel EDL Sync & Blocklist Hygiene FW Auditor.

Offline-first enterprise firewall security auditor aligned with NIST SP 800-53 SC-7/SI-4/SI-5, CISA BOD 22-01 KEV, Spamhaus DROP/Feodo Best Practices.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_M160_LIVE_EDL_SPAMHAUS_FEODO_KEV_SYNC_FW_SEC = [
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

_CHECKS = [('EDLS-01', 'Inbound WAN Rules Missing Threat-Intel EDL Pre-Filter Deny', 'critical', 'Place Spamhaus DROP and abuse.ch Feodo Tracker EDL deny rules above all inbound WAN allow policies.'), ('EDLS-02', 'Outbound Egress Missing C2 Botnet / Feodo EDL Block Rule', 'critical', 'Enforce outbound EDL deny rules against known botnet C2 IPs before general internet egress allows.'), ('EDLS-03', 'EDL Feed Polling Over Unencrypted HTTP Instead of Verified HTTPS', 'high', 'Configure firewall EDL retrievals exclusively over HTTPS with strict TLS certificate validation.'), ('EDLS-04', 'EDL Refresh Interval Exceeds 60 Minutes or Manual-Only', 'medium', 'Set EDL polling intervals to 5-60 minutes so newly published C2 and hijack prefixes block rapidly.'), ('EDLS-05', 'Unrestricted Inbound WAN Service-Any Allow Bypassing EDL', 'critical', 'Eliminate untrusted service-any allow rules and restrict public VIPs to explicit ports after EDL deny.'), ('EDLS-06', 'EDL Blocklist Rules Missing Session-End Logging for SIEM Alerting', 'medium', 'Enable log-end yes on all EDL deny rules so blocked C2/scanner hits alert SOC/SIEM immediately.')]

_BAD_PATTERNS = [
    (0, re.compile('from\\s+untrust.*source\\s+any.*action\\s+allow', re.I)),
    (1, re.compile('from\\s+(?:trust|internal|lan)\\s+to\\s+untrust.*destination\\s+any\\s+service\\s+any\\s+action\\s+allow', re.I)),
    (2, re.compile('http://.*(?:edl|drop|feodo|blocklist)', re.I)),
    (3, re.compile('edl-refresh\\s+(?:manual|daily|weekly|1440)', re.I)),
    (4, re.compile('from\\s+untrust.*service\\s+any\\s+action\\s+allow', re.I)),
    (5, re.compile('action\\s+allow(?!.*log-end\\s+yes)', re.I)),
]

_ALLOWED_EDL_HOSTS = {
    "spamhaus_drop": ("www.spamhaus.org", "/drop/drop.txt"),
    "feodo_ipblocklist": ("feodotracker.abuse.ch", "/downloads/ipblocklist.txt"),
    "cisa_kev": ("www.cisa.gov", "/sites/default/files/feeds/known_exploited_vulnerabilities.json"),
}


def fetch_public_edl_feed(feed_key: str, *, timeout: int = 12) -> dict:
    """Fetch an allow-listed zero-key public threat-intel EDL feed over HTTPS with SHA-256 provenance."""
    import hashlib
    import http.client
    import ssl

    if feed_key not in _ALLOWED_EDL_HOSTS:
        raise ValueError(f"Unsupported EDL feed key: {feed_key}")
    host, path = _ALLOWED_EDL_HOSTS[feed_key]
    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(host, 443, timeout=timeout, context=ctx)
    try:
        conn.request("GET", path, headers={"User-Agent": "MMIT-EDL-Verifier/1.0"})
        resp = conn.getresponse()
        raw = resp.read(2 * 1024 * 1024)
        status = int(resp.status)
    finally:
        conn.close()
    text = raw.decode("utf-8", errors="replace")
    entries = [
        ln.split(";")[0].strip()
        for ln in text.splitlines()
        if ln.strip() and not ln.strip().startswith(("#", ";"))
    ]
    return {
        "feed": feed_key,
        "host": host,
        "http_status": status,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "entry_count": len(entries),
        "sample_entries": entries[:5],
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }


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
        "standards": "NIST SP 800-53 SC-7/SI-4/SI-5, CISA BOD 22-01 KEV, Spamhaus DROP/Feodo Best Practices",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/m160-live-edl-spamhaus-feodo-kev-sync-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Milestone 160th: Live Zero-Key Threat-Intel EDL Sync & Blocklist Hygiene FW Auditor")
    esc_std = html.escape("NIST SP 800-53 SC-7/SI-4/SI-5, CISA BOD 22-01 KEV, Spamhaus DROP/Feodo Best Practices")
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


@router.get("/network/m160-live-edl-spamhaus-feodo-kev-sync-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = ["# Milestone 160th: Live Zero-Key Threat-Intel EDL Sync & Blocklist Hygiene FW Auditor", "", "Standards: NIST SP 800-53 SC-7/SI-4/SI-5, CISA BOD 22-01 KEV, Spamhaus DROP/Feodo Best Practices", "", "| ID | Check | Severity |", "| --- | --- | --- |"]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/m160-live-edl-spamhaus-feodo-kev-sync-fw-sec/audit")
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

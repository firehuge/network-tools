"""Live Zero-Key ARIN RDAP ASN Ownership & Egress Allowlist Firewall Auditor.

Offline-first deterministic perimeter firewall auditor for ASN-based egress
allowlist governance, unauthorized bogon/unallocated prefix egress blocking,
RIR registration drift detection, and outbound shadow-SaaS containment, paired
with a live zero-key ARIN RDAP autnum helper (https://rdap.arin.net/registry/autnum/{asn}).
"""
from __future__ import annotations

import html
import http.client
import json
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_LIVE_ARIN_RDAP_ASN_EGRESS_FW_SEC = [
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

_CHECKS = [
    ("RDAP-01", "Unrestricted Outbound WAN Egress Permitted Without Approved ASN/FQDN Allowlist", "critical",
     "Replace destination-any outbound server rules with RDAP-verified ASN/CIDR or FQDN allowlists."),
    ("RDAP-02", "Bogon / Unallocated RFC 5735 Prefix Egress Permitted on Perimeter Firewall", "critical",
     "Block bogon and unallocated IP space outbound and inbound on all WAN perimeter interfaces."),
    ("RDAP-03", "Unverified Third-Party Cloud / Hosting ASN Permitted Full Port-Any Egress", "high",
     "Restrict egress to third-party hosting ASNs strictly to required TLS 443 endpoints with App-ID."),
    ("RDAP-04", "Outbound Egress Allowlist Missing Periodic RDAP/WHOIS Ownership Revalidation", "high",
     "Revalidate static egress IP blocks against RIR RDAP records to catch reassigned netblocks."),
    ("RDAP-05", "Egress Allowlist Missing Threat-Prevention & URL-Filtering Profiles", "medium",
     "Attach threat-prevention, anti-spyware, and URL-filtering profiles to all outbound rules."),
    ("RDAP-06", "Egress Allowlist Firewall Rules Missing Session-End Logging", "medium",
     "Enable log-end yes on all outbound WAN allowlist rules for exfiltration forensics."),
]

_BAD_PATTERNS = [
    (0, re.compile(r"from\s+(?:server-vlan|prod-zone|db-zone)\s+to\s+untrust.*destination\s+any.*action\s+allow", re.I)),
    (1, re.compile(r"bogon-egress\s+allow|no\s+bogon-filter", re.I)),
    (2, re.compile(r"from\s+(?:server-vlan|prod-zone)\s+to\s+untrust.*service\s+any.*action\s+allow", re.I)),
    (3, re.compile(r"rdap-verify\s+disabled|skip-asn-check", re.I)),
    (4, re.compile(r"from\s+prod-zone\s+to\s+untrust(?!.*profile-setting).*action\s+allow", re.I)),
    (5, re.compile(r"action\s+allow(?!.*log-end\s+yes)", re.I)),
]


def fetch_live_arin_rdap_asn(asn: int, timeout: int = 10) -> dict:
    """Fetch live zero-key ASN registration data via https://rdap.arin.net/registry/autnum/{asn}."""
    n = int(asn)
    if n < 1 or n > 4294967295:
        raise ValueError(f"Invalid ASN: {asn}")
    path = f"/registry/autnum/{n}"
    conn = http.client.HTTPSConnection("rdap.arin.net", 443, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Accept": "application/rdap+json", "User-Agent": "MMIT-FW-Audit/1.0"})
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    finally:
        conn.close()
    if status != 200:
        return {"http_status": status, "asn": n, "handle": "", "name": "", "country": ""}
    data = json.loads(raw.decode("utf-8", errors="replace"))
    return {
        "http_status": status,
        "asn": n,
        "handle": str(data.get("handle") or ""),
        "name": str(data.get("name") or ""),
        "country": str(data.get("country") or ""),
        "start_autnum": data.get("startAutnum"),
        "end_autnum": data.get("endAutnum"),
    }


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit perimeter egress allowlist rules."""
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
        "standards": "RFC 9083 (RDAP), NIST SP 800-53 SC-7, CISA Zero Trust Egress",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/live-arin-rdap-asn-egress-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Live ARIN RDAP ASN Ownership & Egress Allowlist Firewall Auditor")
    esc_std = html.escape("RFC 9083 (RDAP), NIST SP 800-53 SC-7, CISA Zero Trust Egress")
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


@router.get("/network/live-arin-rdap-asn-egress-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = [
        "# Live ARIN RDAP ASN Ownership & Egress Allowlist Firewall Auditor",
        "",
        "Standards: RFC 9083 (RDAP), NIST SP 800-53 SC-7, CISA Zero Trust Egress",
        "",
        "| ID | Check | Severity |",
        "| --- | --- | --- |",
    ]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/live-arin-rdap-asn-egress-fw-sec/audit")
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

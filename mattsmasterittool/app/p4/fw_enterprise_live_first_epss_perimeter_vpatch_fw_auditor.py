"""Live FIRST EPSS v1 Perimeter Firewall CVE Prioritization & Virtual-Patch Auditor.

Offline-first deterministic perimeter virtual-patch/IPS firewall auditor paired
with an allow-listed zero-key HTTPS live sync helper for api.first.org/data/v1/epss.
Aligned with CISA BOD 22-01, FIRST EPSS v1, and NIST SP 800-53 SI-2/SC-7.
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

COLS_LIVE_FIRST_EPSS_PERIMETER_VPATCH_FW_SEC = [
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

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")

_CHECKS = [
    ("EPSS-01", "EPSS >= 0.80 Perimeter Edge-VPN CVE Unmitigated (No Virtual-Patch IPS)", "critical",
     "Apply strict IPS vulnerability-protection signatures and emergency firmware patching for EPSS >= 0.80 CVEs."),
    ("EPSS-02", "Perimeter SSL-VPN / Portal Exposed Without Threat-Prevention Profile", "critical",
     "Bind strict threat-prevention / IPS + anti-spyware profiles to every inbound WAN SSL-VPN/portal rule."),
    ("EPSS-03", "Unauthenticated Edge-Gateway Telemetry/Admin URI Exposed to WAN", "critical",
     "Block external WAN access to edge gateway telemetry, admin, and XML-API management URIs."),
    ("EPSS-04", "High-EPSS DMZ Application Rule Missing WAF / Reverse-Proxy Inspection", "high",
     "Place WAN-facing DMZ services behind TLS-terminating WAF / reverse-proxy inspection."),
    ("EPSS-05", "Threat-Signature Auto-Update Disabled on Perimeter Firewall", "high",
     "Enable hourly automated threat-prevention and vulnerability-signature downloads on perimeter firewalls."),
    ("EPSS-06", "Perimeter Threat-Prevention Rules Missing Session-End Logging", "medium",
     "Enable log-end yes on all perimeter allow and deny rules for exploit-attempt detection."),
]

_BAD_PATTERNS = [
    (0, re.compile(r"(?:CVE-2024-3400|CVE-2024-21762|CVE-2023-46805|CVE-2024-20353).*unpatched", re.I)),
    (1, re.compile(r"from\s+untrust\s+to\s+(?:vpn-zone|dmz).*(?:ips-profile\s+none|profile-setting\s+none)", re.I)),
    (2, re.compile(r"from\s+(?:untrust|any).*(?:telemetry-uri|xml-api-wan|mgmt-wan).*action\s+allow", re.I)),
    (3, re.compile(r"from\s+untrust\s+to\s+dmz.*waf-bypass.*action\s+allow", re.I)),
    (4, re.compile(r"threat-updates\s+disabled|signature-update\s+manual", re.I)),
    (5, re.compile(r"action\s+allow(?!.*log-end\s+yes)", re.I)),
]


def fetch_live_epss_scores(cve_ids: list[str], timeout: int = 10) -> dict:
    """Fetch live zero-key EPSS v1 scores from https://api.first.org/data/v1/epss."""
    cleaned = [str(c).strip().upper() for c in cve_ids if str(c).strip()]
    if not cleaned or len(cleaned) > 25:
        raise ValueError("Provide between 1 and 25 valid CVE IDs")
    for cid in cleaned:
        if not _CVE_RE.match(cid):
            raise ValueError(f"Invalid CVE identifier: {cid}")
    qs = ",".join(cleaned)
    conn = http.client.HTTPSConnection("api.first.org", timeout=timeout)
    try:
        conn.request("GET", f"/data/v1/epss?cve={qs}", headers={"User-Agent": "MMIT-FW-Audit/1.0"})
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    finally:
        conn.close()
    if status != 200:
        return {"status": status, "count": 0, "scores": {}}
    body = json.loads(raw.decode("utf-8", errors="replace"))
    scores = {}
    for row in body.get("data", []):
        cid = str(row.get("cve", ""))
        if cid:
            scores[cid] = {
                "epss": float(row.get("epss", 0.0)),
                "percentile": float(row.get("percentile", 0.0)),
                "date": str(row.get("date", "")),
            }
    return {"status": status, "count": len(scores), "scores": scores}


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit perimeter virtual-patch & high-EPSS mitigation posture."""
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
        "standards": "FIRST EPSS v1, CISA BOD 22-01, NIST SP 800-53 SI-2/SC-7",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/live-first-epss-perimeter-vpatch-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Live FIRST EPSS v1 Perimeter Firewall CVE Prioritization & Virtual-Patch Auditor")
    esc_std = html.escape("FIRST EPSS v1, CISA BOD 22-01, NIST SP 800-53 SI-2/SC-7")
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


@router.get("/network/live-first-epss-perimeter-vpatch-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = [
        "# Live FIRST EPSS v1 Perimeter Firewall CVE Prioritization & Virtual-Patch Auditor",
        "",
        "Standards: FIRST EPSS v1, CISA BOD 22-01, NIST SP 800-53 SI-2/SC-7",
        "",
        "| ID | Check | Severity |",
        "| --- | --- | --- |",
    ]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/live-first-epss-perimeter-vpatch-fw-sec/audit")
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

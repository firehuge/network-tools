"""Live endoflife.date Firewall OS Firmware EOL & Support-Window Exposure Auditor.

Offline-first deterministic firewall firmware EOL & perimeter exposure auditor
paired with an allow-listed zero-key HTTPS live sync helper for endoflife.date
(panos, fortios, opnsense, cisco-ios-xe). Aligned with NIST SP 800-53 SI-2/SA-22/SC-7.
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

COLS_LIVE_ENDOFLIFE_FW_OS_EOL_EXPOSURE_SEC = [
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

ALLOWED_EOL_SLUGS = ("panos", "fortios", "opnsense", "cisco-ios-xe")

_CHECKS = [
    ("FWEOL-01", "End-of-Life PAN-OS Branch (<=10.1 or <=9.x) Active on Perimeter", "critical",
     "Upgrade perimeter Palo Alto firewalls to supported PAN-OS 11.1/11.2/12.x release trains immediately."),
    ("FWEOL-02", "End-of-Life FortiOS Branch (<=6.4 or <=7.0) Active on Perimeter", "critical",
     "Upgrade FortiGate perimeter appliances to supported FortiOS 7.4/7.6/8.0 release trains immediately."),
    ("FWEOL-03", "End-of-Life Cisco IOS-XE / OPNsense Branch Active in Production", "high",
     "Upgrade legacy IOS-XE (<17.9) or OPNsense (<24.7) edge devices to supported release cycles."),
    ("FWEOL-04", "EOL Firewall Management Interface Exposed to Untrusted WAN", "critical",
     "Remove WAN access to firewall management immediately and move to OOB management VLAN."),
    ("FWEOL-05", "Unsupported / Unpatched Firmware Missing Compensating Virtual-Patch IPS", "high",
     "Apply strict IPS/vulnerability-protection profiles while scheduling emergency firmware upgrades."),
    ("FWEOL-06", "Perimeter Firewall Rules Missing Session-End Logging During EOL Window", "medium",
     "Enable log-end yes on all perimeter rules to ensure full forensic telemetry."),
]

_BAD_PATTERNS = [
    (0, re.compile(r"pan-?os\s+(?:8\.|9\.|10\.0|10\.1)", re.I)),
    (1, re.compile(r"fortios\s+(?:6\.|7\.0)", re.I)),
    (2, re.compile(r"(?:ios-?xe\s+(?:16\.|17\.[0-6])|opnsense\s+(?:21\.|22\.|23\.))", re.I)),
    (3, re.compile(r"from\s+(?:untrust|any)\s+to\s+fw-mgmt.*action\s+allow", re.I)),
    (4, re.compile(r"ips-profile\s+none|vulnerability-profile\s+disabled", re.I)),
    (5, re.compile(r"action\s+allow(?!.*log-end\s+yes)", re.I)),
]


def fetch_live_endoflife_cycles(slug: str, timeout: int = 10) -> dict:
    """Fetch live zero-key release cycles from https://endoflife.date/api/<slug>.json."""
    if slug not in ALLOWED_EOL_SLUGS:
        raise ValueError(f"Unsupported firewall OS slug: {slug}")
    conn = http.client.HTTPSConnection("endoflife.date", timeout=timeout)
    try:
        conn.request("GET", f"/api/{slug}.json", headers={"User-Agent": "MMIT-FW-Audit/1.0"})
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    finally:
        conn.close()
    if status != 200:
        return {"slug": slug, "status": status, "cycle_count": 0, "latest_cycle": "", "latest_eol": ""}
    data = json.loads(raw.decode("utf-8", errors="replace"))
    top = data[0] if isinstance(data, list) and data else {}
    return {
        "slug": slug,
        "status": status,
        "cycle_count": len(data) if isinstance(data, list) else 0,
        "latest_cycle": str(top.get("cycle", "")),
        "latest_eol": str(top.get("eol", "")),
    }


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit firewall fleet firmware EOL and perimeter exposure."""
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
        "standards": "NIST SP 800-53 SI-2/SA-22/SC-7, CISA BOD 22-01, endoflife.date",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/live-endoflife-fw-os-eol-exposure-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Live endoflife.date Firewall OS Firmware EOL & Support-Window Exposure Auditor")
    esc_std = html.escape("NIST SP 800-53 SI-2/SA-22/SC-7, CISA BOD 22-01, endoflife.date")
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


@router.get("/network/live-endoflife-fw-os-eol-exposure-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = [
        "# Live endoflife.date Firewall OS Firmware EOL & Support-Window Exposure Auditor",
        "",
        "Standards: NIST SP 800-53 SI-2/SA-22/SC-7, CISA BOD 22-01, endoflife.date",
        "",
        "| ID | Check | Severity |",
        "| --- | --- | --- |",
    ]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/live-endoflife-fw-os-eol-exposure-sec/audit")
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

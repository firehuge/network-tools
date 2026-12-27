"""Live Zero-Key RIPE Stat RPKI ROA & BGP Origin-Validation Perimeter Firewall Auditor.

Offline-first deterministic BGP RPKI Route Origin Validation (RFC 6811/8481),
GTSM TTL security (RFC 5082), and max-prefix perimeter firewall auditor paired
with an allow-listed zero-key HTTPS live sync helper for stat.ripe.net RPKI ROA.
"""
from __future__ import annotations

import html
import http.client
import ipaddress
import json
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_LIVE_RIPE_RPKI_ROA_BGP_ORIGIN_FW_SEC = [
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
    ("RPKI-01", "eBGP Perimeter Missing RPKI Invalid-Route Drop Policy (RFC 8481)", "critical",
     "Configure RPKI-to-Router (RTR) cache sessions and drop all RPKI-invalid eBGP prefixes at the edge."),
    ("RPKI-02", "eBGP Peer TCP 179 Exposed to Any/Untrusted Source Without Peer /32", "critical",
     "Restrict TCP 179 strictly to configured eBGP neighbor /32 peer IPs with TCP-AO/MD5 authentication."),
    ("RPKI-03", "eBGP Session Missing Maximum-Prefix Limit (Route-Leak / OOM Risk)", "high",
     "Enforce strict maximum-prefix limits with teardown/restart timers on every external BGP peer."),
    ("RPKI-04", "eBGP Peer Missing GTSM TTL-Security (RFC 5082) or TCP-AO/MD5 Auth", "high",
     "Enable GTSM TTL-security hops 1 and TCP-AO/MD5 authentication on all direct eBGP peerings."),
    ("RPKI-05", "RPKI RTR Cache TCP 3323/8282 Exposed to Untrusted WAN", "high",
     "Restrict RPKI validator RTR sessions strictly to internal management/loopback subnets over SSH/TLS."),
    ("RPKI-06", "BGP Perimeter Firewall Rules Missing Session-End Logging", "medium",
     "Enable log-end yes on all BGP/RTR perimeter firewall rules."),
]

_BAD_PATTERNS = [
    (0, re.compile(r"rpki-validation\s+disabled|allow-rpki-invalid", re.I)),
    (1, re.compile(r"source\s+any.*tcp-179.*action\s+allow", re.I)),
    (2, re.compile(r"no\s+maximum-prefix|max-prefix\s+unlimited", re.I)),
    (3, re.compile(r"bgp-auth\s+none|no\s+ttl-security", re.I)),
    (4, re.compile(r"(?:from\s+(?:untrust|any)|source\s+any).*(?:3323|8282).*action\s+allow", re.I)),
    (5, re.compile(r"action\s+allow(?!.*log-end\s+yes)", re.I)),
]


def fetch_live_rpki_validation(asn: int, prefix: str, timeout: int = 10) -> dict:
    """Fetch live zero-key RPKI ROA validation from https://stat.ripe.net/data/rpki-validation/data.json."""
    if not isinstance(asn, int) or asn <= 0 or asn > 4294967295:
        raise ValueError(f"Invalid ASN: {asn}")
    net = ipaddress.ip_network(str(prefix).strip(), strict=False)
    pfx = str(net)
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/data/rpki-validation/data.json?resource={asn}&prefix={pfx}",
            headers={"User-Agent": "MMIT-FW-Audit/1.0"},
        )
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    finally:
        conn.close()
    if status != 200:
        return {"http_status": status, "asn": asn, "prefix": pfx, "rpki_status": "error", "roa_count": 0}
    data = json.loads(raw.decode("utf-8", errors="replace")).get("data", {})
    return {
        "http_status": status,
        "asn": asn,
        "prefix": pfx,
        "rpki_status": str(data.get("status", "unknown")),
        "roa_count": len(data.get("validating_roas", []) or []),
    }


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit BGP RPKI ROA and perimeter peering firewall rules."""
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
        "standards": "RFC 6811, RFC 8481, RFC 5082, NIST SP 800-189, MANRS",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/live-ripe-rpki-roa-bgp-origin-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Live RIPE Stat RPKI ROA & BGP Origin-Validation Perimeter Firewall Auditor")
    esc_std = html.escape("RFC 6811, RFC 8481, RFC 5082, NIST SP 800-189, MANRS")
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


@router.get("/network/live-ripe-rpki-roa-bgp-origin-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = [
        "# Live RIPE Stat RPKI ROA & BGP Origin-Validation Perimeter Firewall Auditor",
        "",
        "Standards: RFC 6811, RFC 8481, RFC 5082, NIST SP 800-189, MANRS",
        "",
        "| ID | Check | Severity |",
        "| --- | --- | --- |",
    ]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/live-ripe-rpki-roa-bgp-origin-fw-sec/audit")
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

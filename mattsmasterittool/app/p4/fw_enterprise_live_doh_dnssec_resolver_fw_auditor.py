"""Live Zero-Key Cloudflare DoH DNSSEC DS/AD & Perimeter Resolver Firewall Auditor.

Offline-first deterministic DNS perimeter firewall auditor for recursive-resolver
containment, DNSSEC validation enforcement, rogue DoH/DoT egress blocking, and
AXFR zone-transfer lockdown, paired with a zero-key live Cloudflare DoH helper.
"""
from __future__ import annotations

import html
import http.client
import json
import re
import urllib.parse
from datetime import datetime, timezone
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

COLS_LIVE_DOH_DNSSEC_RESOLVER_FW_SEC = [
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

_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", re.I)

_CHECKS = [
    ("DOH-01", "Internal Recursive Resolver UDP/TCP 53 Exposed to Untrusted WAN (Open Resolver)", "critical",
     "Block inbound WAN UDP/TCP 53 to internal recursive resolvers; expose only authoritative DNS in DMZ."),
    ("DOH-02", "DNS Zone-Transfer TCP 53 (AXFR/IXFR) Permitted Without Secondary /32 Allowlist", "critical",
     "Restrict TCP 53 AXFR/IXFR strictly to authenticated TSIG secondary name-server /32 IPs."),
    ("DOH-03", "Unrestricted Outbound UDP/TCP 53 & DoT 853 Bypass Permitted From User/Server VLANs", "high",
     "Force all internal DNS queries through approved internal resolvers and block direct WAN 53/853 bypass."),
    ("DOH-04", "DNSSEC Validation Disabled on Enterprise Perimeter Resolver Policy", "high",
     "Enable strict DNSSEC validation (AD-bit enforcement) on all enterprise recursive resolvers."),
    ("DOH-05", "DNS Sinkhole / RPZ Threat-Feed Inspection Missing on Outbound Resolver Rule", "medium",
     "Attach anti-spyware DNS sinkhole and RPZ security profiles to outbound resolver firewall rules."),
    ("DOH-06", "DNS Perimeter Firewall Policies Missing Session-End Logging", "medium",
     "Enable log-end yes on all DNS/DoH/DoT perimeter firewall rules."),
]

_BAD_PATTERNS = [
    (0, re.compile(r"from\s+(?:untrust|any).*to\s+dns-recursive.*(?:udp-53|tcp-53).*action\s+allow", re.I)),
    (1, re.compile(r"(?:from\s+(?:untrust|any)|source\s+any).*axfr.*action\s+allow", re.I)),
    (2, re.compile(r"from\s+(?:user-vlan|server-vlan)\s+to\s+untrust.*(?:udp-53|tcp-853).*action\s+allow", re.I)),
    (3, re.compile(r"dnssec-validation\s+disabled|no\s+dnssec", re.I)),
    (4, re.compile(r"from\s+dns-recursive\s+to\s+untrust.*udp-53(?!.*profile-setting).*action\s+allow", re.I)),
    (5, re.compile(r"action\s+allow(?!.*log-end\s+yes)", re.I)),
]


def fetch_live_doh_dnssec(domain: str, rtype: str = "DS", timeout: int = 10) -> dict:
    """Fetch live zero-key DNSSEC validation via https://cloudflare-dns.com/dns-query."""
    dom = str(domain or "").strip().lower().rstrip(".")
    if not dom or len(dom) > 253 or not _DOMAIN_RE.match(dom):
        raise ValueError(f"Invalid domain: {domain}")
    rt = str(rtype or "DS").strip().upper()
    if rt not in ("DS", "DNSKEY", "CAA", "A", "AAAA"):
        raise ValueError(f"Unsupported record type: {rtype}")
    path = f"/dns-query?name={urllib.parse.quote(dom)}&type={urllib.parse.quote(rt)}&do=1"
    conn = http.client.HTTPSConnection("cloudflare-dns.com", 443, timeout=timeout)
    try:
        conn.request("GET", path, headers={"Accept": "application/dns-json", "User-Agent": "MMIT-FW-Audit/1.0"})
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    finally:
        conn.close()
    if status != 200:
        return {"http_status": status, "domain": dom, "rtype": rt, "ad": False, "answer_count": 0}
    data = json.loads(raw.decode("utf-8", errors="replace"))
    return {
        "http_status": status,
        "domain": dom,
        "rtype": rt,
        "ad": bool(data.get("AD")),
        "answer_count": len(data.get("Answer") or []),
    }


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit DNS/DNSSEC/DoH perimeter firewall rules."""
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
        "standards": "NIST SP 800-81-2, CISA Protective DNS, RFC 8484, RFC 4033",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/live-doh-dnssec-resolver-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Live Cloudflare DoH DNSSEC & Perimeter Resolver Firewall Auditor")
    esc_std = html.escape("NIST SP 800-81-2, CISA Protective DNS, RFC 8484, RFC 4033")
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


@router.get("/network/live-doh-dnssec-resolver-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = [
        "# Live Cloudflare DoH DNSSEC & Perimeter Resolver Firewall Auditor",
        "",
        "Standards: NIST SP 800-81-2, CISA Protective DNS, RFC 8484, RFC 4033",
        "",
        "| ID | Check | Severity |",
        "| --- | --- | --- |",
    ]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/live-doh-dnssec-resolver-fw-sec/audit")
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

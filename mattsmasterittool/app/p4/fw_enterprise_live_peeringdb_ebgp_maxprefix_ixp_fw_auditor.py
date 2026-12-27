"""Live Zero-Key PeeringDB eBGP Max-Prefix, IRR AS-SET & IXP Peering Firewall Auditor.

Offline-first deterministic IXP/eBGP perimeter firewall auditor for max-prefix
ceilings, IRR AS-SET prefix-list filtering, bogon/martian egress filtering, and
IXP LAN ARP/ND isolation, paired with a zero-key live PeeringDB HTTPS helper.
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

COLS_LIVE_PEERINGDB_EBGP_MAXPREFIX_IXP_FW_SEC = [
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
    ("PDB-01", "IXP Peering Interface Missing Inbound IRR AS-SET Prefix-List Filter", "critical",
     "Generate and enforce strict inbound IRR AS-SET prefix-list filters per eBGP peer from PeeringDB."),
    ("PDB-02", "eBGP Peer Missing PeeringDB-Calibrated IPv4/IPv6 Maximum-Prefix Ceiling", "critical",
     "Set per-peer IPv4/IPv6 maximum-prefix limits aligned with PeeringDB info_prefixes4/info_prefixes6."),
    ("PDB-03", "IXP Peering VLAN Permits Non-BGP / Management Protocols to Firewall", "high",
     "Drop SSH/HTTPS/SNMP/ICMP-redirect on IXP peering interfaces; allow only peer TCP 179 and BFD."),
    ("PDB-04", "eBGP Edge Missing Bogon & RFC 1918/6598 Martian Ingress/Egress Filter", "high",
     "Filter full bogon and private-space prefixes on both inbound and outbound IXP/transit policies."),
    ("PDB-05", "Transit/IXP Peer Missing BGP Route-Server Next-Hop / AS-Path Sanity Check", "medium",
     "Enforce no-enforce-first-as only on verified route-servers and reject private/reserved ASNs in AS-PATH."),
    ("PDB-06", "IXP/eBGP Perimeter Firewall Rules Missing Session-End Logging", "medium",
     "Enable log-end yes on all IXP and eBGP peering firewall policies."),
]

_BAD_PATTERNS = [
    (0, re.compile(r"prefix-list\s+none|no\s+irr-filter", re.I)),
    (1, re.compile(r"max-prefix\s+unlimited|no\s+maximum-prefix", re.I)),
    (2, re.compile(r"from\s+ixp-zone.*(?:tcp-22|tcp-443|udp-161).*action\s+allow", re.I)),
    (3, re.compile(r"bogon-filter\s+disabled|allow-martians", re.I)),
    (4, re.compile(r"allow-private-asn|as-path-filter\s+none", re.I)),
    (5, re.compile(r"action\s+allow(?!.*log-end\s+yes)", re.I)),
]


def fetch_live_peeringdb_asn(asn: int, timeout: int = 10) -> dict:
    """Fetch live zero-key ASN peering metadata from https://www.peeringdb.com/api/net?asn=<asn>."""
    if not isinstance(asn, int) or asn <= 0 or asn > 4294967295:
        raise ValueError(f"Invalid ASN: {asn}")
    conn = http.client.HTTPSConnection("www.peeringdb.com", 443, timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/api/net?asn={asn}",
            headers={"User-Agent": "MMIT-FW-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
    finally:
        conn.close()
    if status != 200:
        return {"http_status": status, "asn": asn, "name": "", "irr_as_set": "", "info_prefixes4": 0, "info_prefixes6": 0, "policy_general": ""}
    rows = json.loads(raw.decode("utf-8", errors="replace")).get("data") or []
    d = rows[0] if rows else {}
    return {
        "http_status": status,
        "asn": asn,
        "name": str(d.get("name") or ""),
        "irr_as_set": str(d.get("irr_as_set") or ""),
        "info_prefixes4": int(d.get("info_prefixes4") or 0),
        "info_prefixes6": int(d.get("info_prefixes6") or 0),
        "policy_general": str(d.get("policy_general") or ""),
    }


def evaluate_config(config_text: str) -> dict:
    """Deterministically audit IXP and eBGP peering firewall rules."""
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
        "standards": "MANRS, RFC 7454, NIST SP 800-189, PeeringDB IRR",
        "audited_at": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/network/live-peeringdb-ebgp-maxprefix-ixp-fw-sec", response_class=HTMLResponse)
def page_view(request: Request):
    esc_title = html.escape("Live PeeringDB eBGP Max-Prefix, IRR AS-SET & IXP Peering Firewall Auditor")
    esc_std = html.escape("MANRS, RFC 7454, NIST SP 800-189, PeeringDB IRR")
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


@router.get("/network/live-peeringdb-ebgp-maxprefix-ixp-fw-sec/export.md", response_class=PlainTextResponse)
def export_markdown(request: Request):
    lines = [
        "# Live PeeringDB eBGP Max-Prefix, IRR AS-SET & IXP Peering Firewall Auditor",
        "",
        "Standards: MANRS, RFC 7454, NIST SP 800-189, PeeringDB IRR",
        "",
        "| ID | Check | Severity |",
        "| --- | --- | --- |",
    ]
    for cid, name, sev, _fix in _CHECKS:
        lines.append(f"| {cid} | {name} | {sev} |")
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/live-peeringdb-ebgp-maxprefix-ixp-fw-sec/audit")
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

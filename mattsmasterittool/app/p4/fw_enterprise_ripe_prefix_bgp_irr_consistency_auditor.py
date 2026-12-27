"""Live Zero-Key RIPE Stat Prefix BGP-vs-WHOIS/IRR Routing Consistency Auditor.

Queries RIPE Stat's public zero-key prefix-routing-consistency API over HTTPS
(stat.ripe.net/data/prefix-routing-consistency/data.json) to reconcile live
BGP announcements (in_bgp) against WHOIS/IRR route objects (in_whois,
irr_sources) and expected origin ASN for perimeter CIDR prefixes. Supports
deterministic offline snapshots for air-gapped audits and CI.
"""
from __future__ import annotations

import html
import http.client
import ipaddress
import json
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV180A"
PAGE_TITLE = "RIPE Stat Prefix BGP-vs-WHOIS/IRR Routing Consistency Auditor"
STANDARDS = "NIST SP 800-53 SC-7/CM-7, MANRS Global Validation, RFC 2622/4012 IRR"

COLS_RIPE_PREFIX_BGP_IRR_CONSISTENCY = [
    ("prefix", "Evaluated Perimeter CIDR Prefix", "text"),
    ("expected_origin_asn", "Expected Origin ASN", "int"),
    ("route_count", "Total BGP/IRR Route Records Evaluated", "int"),
    ("in_bgp_only", "Unregistered BGP Routes (in_bgp=True, in_whois=False)", "int"),
    ("in_whois_only", "Stale Ghost IRR Objects (in_bgp=False, in_whois=True)", "int"),
    ("irr_sources", "Matched IRR Registries", "list"),
    ("live_queried", "Live RIPE Stat API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "BGP-vs-IRR Consistency Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "prefix": "192.0.2.0/24",
    "expected_origin_asn": 64512,
    "live": False,
    "snapshot": {
        "routes": [
            {
                "in_bgp": True,
                "in_whois": True,
                "irr_sources": ["ARIN", "RADB"],
                "prefix": "192.0.2.0/24",
                "origin": 64512,
                "asn_name": "EXAMPLE-NET",
            }
        ]
    },
}


def _validate_prefix(raw: str) -> str:
    return str(ipaddress.ip_network(str(raw or "").strip(), strict=False))


def fetch_ripe_prefix_routing_consistency(prefix: str, timeout: int = 10) -> dict[str, Any]:
    """Fetch live prefix-routing-consistency from stat.ripe.net (SSRF-locked)."""
    clean = _validate_prefix(prefix)
    qs = urllib.parse.urlencode({"resource": clean})
    path = f"/data/prefix-routing-consistency/data.json?{qs}"
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={"User-Agent": "MMIT-Firewall-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(524288)
        if resp.status != 200:
            raise RuntimeError(f"RIPE Stat HTTP {resp.status}")
        payload = json.loads(raw.decode("utf-8", "replace"))
        return payload.get("data") or {}
    finally:
        conn.close()


def audit_ripe_prefix_bgp_irr_consistency(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Audit BGP-vs-WHOIS/IRR consistency for a perimeter CIDR prefix."""
    cfg = dict(_DEFAULT_SAMPLE)
    if isinstance(payload, dict):
        cfg.update(payload)

    prefix = _validate_prefix(cfg.get("prefix") or "192.0.2.0/24")
    expected_asn = int(cfg.get("expected_origin_asn") or 0)
    want_live = bool(cfg.get("live", False))

    live_queried = False
    live_error = ""
    if want_live:
        try:
            data = fetch_ripe_prefix_routing_consistency(prefix)
            live_queried = True
        except Exception as exc:
            live_error = str(exc)
            data = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}
    else:
        data = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    routes = data.get("routes") if isinstance(data.get("routes"), list) else []
    in_bgp_only = 0
    in_whois_only = 0
    unexpected_origins: list[int] = []
    irr_sources: list[str] = []

    for r in routes:
        if not isinstance(r, dict):
            continue
        in_bgp = bool(r.get("in_bgp"))
        in_whois = bool(r.get("in_whois"))
        origin = r.get("origin")
        if in_bgp and not in_whois:
            in_bgp_only += 1
        elif in_whois and not in_bgp:
            in_whois_only += 1
        if expected_asn > 0 and origin is not None:
            try:
                orig_int = int(origin)
                if orig_int != expected_asn and orig_int not in unexpected_origins:
                    unexpected_origins.append(orig_int)
            except (TypeError, ValueError):
                pass
        for src in r.get("irr_sources") or []:
            s = str(src).strip()
            if s and s not in irr_sources:
                irr_sources.append(s)

    findings: list[dict[str, str]] = []
    if not routes:
        findings.append({
            "id": "IRRC-01",
            "severity": "critical",
            "title": "No BGP or IRR Route Records Found for Prefix",
            "detail": f"Prefix {prefix} returned zero BGP and WHOIS/IRR records.",
            "remediation": "Verify prefix announcement and register authoritative IRR route/route6 + RPKI ROA.",
        })
    if in_bgp_only > 0:
        findings.append({
            "id": "IRRC-02",
            "severity": "high",
            "title": "Active BGP Announcement Missing WHOIS/IRR Route Object",
            "detail": f"{in_bgp_only} active BGP route(s) for {prefix} have no matching IRR route object.",
            "remediation": "Publish matching RPSL route/route6 objects in ARIN/RIPE/APNIC/RADB so transit filters accept the prefix.",
        })
    if unexpected_origins:
        findings.append({
            "id": "IRRC-03",
            "severity": "critical",
            "title": "Unexpected Origin ASN in BGP/IRR Records",
            "detail": f"Expected AS{expected_asn} for {prefix}, observed unexpected origin(s): {unexpected_origins}.",
            "remediation": "Audit unauthorized MOAS/IRR entries and enforce RPKI ROA validation with upstream peers.",
        })
    if in_whois_only > 0:
        findings.append({
            "id": "IRRC-04",
            "severity": "medium",
            "title": "Stale Ghost IRR Route Object Not Announced in BGP",
            "detail": f"{in_whois_only} WHOIS/IRR route object(s) for {prefix} are not currently seen in BGP.",
            "remediation": "Purge obsolete IRR route objects to prevent hijacker reuse of stale transit filter entries.",
        })

    sevs = {f["severity"] for f in findings}
    if "critical" in sevs or "high" in sevs:
        status = "fail"
    elif "medium" in sevs:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "prefix": prefix,
        "expected_origin_asn": expected_asn,
        "route_count": len(routes),
        "in_bgp_only": in_bgp_only,
        "in_whois_only": in_whois_only,
        "irr_sources": irr_sources,
        "live_queried": live_queried,
        "live_error": live_error,
        "status": status,
        "findings": findings,
    }


@router.get("/network/ripe-prefix-bgp-irr-consistency", response_class=HTMLResponse)
async def ripe_prefix_bgp_irr_page(request: Request) -> HTMLResponse:
    sample = audit_ripe_prefix_bgp_irr_consistency()
    esc_title = html.escape(PAGE_TITLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['id'])}</th>"
        f"<td>{html.escape(f['title'])}</td>"
        f"<td>{html.escape(f['severity'])}</td>"
        f"<td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>All BGP-vs-IRR consistency checks passed</td><td>info</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1>"
        f"<p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Sample Prefix: <code>{html.escape(sample['prefix'])}</code> | "
        f"Routes: <strong>{sample['route_count']}</strong> | "
        f"Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th>"
        f"<th scope=\"col\">Severity</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"<p><a href=\"/network/ripe-prefix-bgp-irr-consistency/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-prefix-bgp-irr-consistency/export.md", response_class=PlainTextResponse)
async def ripe_prefix_bgp_irr_md() -> PlainTextResponse:
    sample = audit_ripe_prefix_bgp_irr_consistency()
    lines = [
        f"# {PAGE_TITLE}",
        "",
        f"Standards: {STANDARDS}",
        "",
        f"- Prefix: `{sample['prefix']}`",
        f"- Expected Origin ASN: `AS{sample['expected_origin_asn']}`",
        f"- Routes Evaluated: `{sample['route_count']}`",
        f"- IRR Sources: `{sample['irr_sources']}`",
        f"- Status: `{sample['status']}`",
    ]
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/ripe-prefix-bgp-irr-consistency/audit")
async def ripe_prefix_bgp_irr_audit_api(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_ripe_prefix_bgp_irr_consistency(payload if isinstance(payload, dict) else {}))


def register(app, T=None):
    app.include_router(router)

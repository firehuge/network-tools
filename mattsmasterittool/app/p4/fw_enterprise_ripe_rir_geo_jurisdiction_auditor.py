"""Live Zero-Key RIPE Stat RIR-Geo Jurisdiction & Sovereign-Routing Geo-Fence Auditor.

Queries RIPE NCC's public zero-key RIPE Stat RIR-Geo API over HTTPS
(stat.ripe.net/data/rir-geo/data.json?resource=<prefix>) to verify authoritative
RIR-registered country/jurisdiction codes for perimeter firewall peer prefixes,
enforce sovereign-routing country allowlists, and flag sanctioned/blocked
jurisdictions. Supports deterministic offline snapshots for air-gapped audits
and CI.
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

MODULE_CODE = "FWV186A"
PAGE_TITLE = "RIPE Stat RIR-Geo Jurisdiction & Sovereign-Routing Geo-Fence Auditor"
STANDARDS = "NIST SP 800-53 SC-7/PM-16, OFAC/Sanctioned-Region Perimeter Controls, Sovereign Routing Hygiene"

COLS_RIPE_RIR_GEO_JURISDICTION = [
    ("resource", "Evaluated IP / BGP Prefix", "text"),
    ("countries", "RIR-Registered Country Codes", "list"),
    ("blocked_hits", "Matched Blocked / Sanctioned Countries", "list"),
    ("outside_allowlist", "Countries Outside Allowed Jurisdiction Set", "list"),
    ("result_time", "RIR-Geo Snapshot Timestamp", "text"),
    ("live_queried", "Live RIPE Stat RIR-Geo API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Jurisdiction & Sovereign Geo-Fence Findings", "list"),
]

_DEFAULT_BLOCKED = {"KP", "IR", "SY", "CU", "BY", "RU"}

_DEFAULT_SAMPLE = {
    "resource": "192.0.2.0/24",
    "allowed_countries": ["US", "CA", "GB", "AU"],
    "blocked_countries": sorted(_DEFAULT_BLOCKED),
    "live": False,
    "snapshot": {
        "result_time": "2026-12-25T00:00:00",
        "located_resources": [{"resource": "192.0.2.0/24", "location": "US"}],
    },
}


def _validate_resource(raw: str) -> str:
    txt = str(raw or "").strip()
    if "/" in txt:
        return str(ipaddress.ip_network(txt, strict=False))
    return str(ipaddress.ip_address(txt))


def fetch_ripe_rir_geo(resource: str, timeout: int = 12) -> dict[str, Any]:
    """Fetch live RIR-Geo jurisdiction data from stat.ripe.net (SSRF-locked)."""
    clean_res = _validate_resource(resource)
    path = f"/data/rir-geo/data.json?{urllib.parse.urlencode({'resource': clean_res})}"
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Accept": "application/json",
                "User-Agent": "MMIT-FW-Audit/1.0",
            },
        )
        resp = conn.getresponse()
        raw = resp.read(262144)
        if resp.status != 200:
            raise RuntimeError(f"RIPE Stat HTTP {resp.status}")
        parsed = json.loads(raw.decode("utf-8", errors="replace"))
        if not isinstance(parsed, dict) or parsed.get("status") != "ok":
            raise RuntimeError("RIPE Stat returned non-ok status")
        data = parsed.get("data")
        return data if isinstance(data, dict) else {}
    finally:
        conn.close()


def audit_policy(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    cfg = payload if isinstance(payload, dict) else {}
    raw_res = str(cfg.get("resource") or "192.0.2.0/24").strip()
    allowed_raw = cfg.get("allowed_countries")
    allowed = {str(c).strip().upper() for c in (allowed_raw if isinstance(allowed_raw, list) else []) if str(c).strip()}
    blocked_raw = cfg.get("blocked_countries")
    blocked = (
        {str(c).strip().upper() for c in blocked_raw if str(c).strip()}
        if isinstance(blocked_raw, list)
        else set(_DEFAULT_BLOCKED)
    )
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        resource = _validate_resource(raw_res)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "resource": raw_res,
            "countries": [],
            "blocked_hits": [],
            "outside_allowlist": [],
            "result_time": "",
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "RGEO-00",
                "severity": "critical",
                "title": "Invalid IP or CIDR Resource Format",
                "detail": str(exc),
                "remediation": "Supply a valid IPv4/IPv6 address or CIDR prefix (e.g., 192.0.2.0/24).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_rir_geo(resource)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "resource": resource,
                "countries": [],
                "blocked_hits": [],
                "outside_allowlist": [],
                "result_time": "",
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "RGEO-01",
                    "severity": "high",
                    "title": "Live RIPE Stat RIR-Geo Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {resource}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    located = snap.get("located_resources") if isinstance(snap.get("located_resources"), list) else []
    countries = sorted({
        str(item.get("location") or "").strip().upper()
        for item in located
        if isinstance(item, dict) and str(item.get("location") or "").strip()
    })
    result_time = str(snap.get("result_time") or "")
    blocked_hits = sorted(c for c in countries if c in blocked)
    outside_allowlist = sorted(c for c in countries if allowed and c not in allowed)

    if not countries:
        findings.append({
            "check_id": "RGEO-02",
            "severity": "high",
            "title": "No RIR Jurisdiction Country Code Found",
            "detail": f"Resource {resource} returned no authoritative RIR-Geo country code (bogon or unallocated block).",
            "remediation": "Deny unallocated/bogon space on perimeter ingress and verify partner IP assignment.",
        })

    if blocked_hits:
        findings.append({
            "check_id": "RGEO-03",
            "severity": "critical",
            "title": "Resource Registered in Blocked / Sanctioned Jurisdiction",
            "detail": f"Resource {resource} mapped to blocked RIR country code(s): {blocked_hits}.",
            "remediation": "Enforce perimeter geo-fence block rule and revoke allowlist entries for sanctioned jurisdictions.",
        })

    if outside_allowlist:
        findings.append({
            "check_id": "RGEO-04",
            "severity": "high",
            "title": "Resource Outside Sovereign-Routing Country Allowlist",
            "detail": f"Resource {resource} mapped to {outside_allowlist} outside allowed set {sorted(allowed)}.",
            "remediation": "Confirm sovereign-data-residency policy before permitting traffic to/from this prefix.",
        })

    if len(countries) > 1:
        findings.append({
            "check_id": "RGEO-05",
            "severity": "medium",
            "title": "Multi-Jurisdiction RIR Allocation Span Detected",
            "detail": f"Resource {resource} spans {len(countries)} RIR countries ({countries}).",
            "remediation": "Narrow firewall allowlist from aggregate block to specific /24 or /32 partner endpoints.",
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
        "resource": resource,
        "countries": countries,
        "blocked_hits": blocked_hits,
        "outside_allowlist": outside_allowlist,
        "result_time": result_time,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Resource**: `{res.get('resource')}` | **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **RIR Countries**: `{res.get('countries')}` | **Blocked Hits**: `{res.get('blocked_hits')}`",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (RIR jurisdiction geo-fence checks passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-rir-geo-jurisdiction", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>RIR jurisdiction checks passed</td><td>Maintain sovereign geo-fence allowlists</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Resource: <code>{html.escape(sample['resource'])}</code> | Countries: <strong>{html.escape(','.join(sample['countries']))}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-rir-geo-jurisdiction.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-rir-geo-jurisdiction/audit")
async def api_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_policy(payload if isinstance(payload, dict) else {}))


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

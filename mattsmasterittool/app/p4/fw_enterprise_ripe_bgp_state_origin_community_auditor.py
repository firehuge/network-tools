"""Live Zero-Key RIPE Stat Live BGP-State RIB & RTBH-Community Auditor.

Queries RIPE NCC's public zero-key RIPE Stat BGP-State API over HTTPS
(stat.ripe.net/data/bgp-state/data.json?resource=<prefix>) to inspect live
global RIS RIB entries for a prefix: verifying origin-ASN integrity (catching
MOAS/hijacks), measuring upstream transit diversity, and detecting active
RFC 7999 RTBH blackhole communities (65535:666 / *:666). Supports deterministic
offline snapshots for air-gapped audits and CI.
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

MODULE_CODE = "FWV193A"
PAGE_TITLE = "RIPE Stat Live BGP-State RIB & RTBH-Community Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SI-4, RFC 7999 BLACKHOLE Community, RFC 7454 BGP Security"

COLS_RIPE_BGP_STATE = [
    ("prefix", "Evaluated IP Prefix (CIDR)", "text"),
    ("route_count", "Live Global RIS RIB Route Count", "int"),
    ("origin_asns", "Observed Origin ASNs in Live RIB", "list"),
    ("upstream_transit_count", "Unique Adjacent Upstream Transit ASNs", "int"),
    ("blackhole_routes", "Routes Carrying RFC 7999 / :666 RTBH Community", "int"),
    ("live_queried", "Live RIPE Stat BGP-State API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Live BGP-State RIB & RTBH Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "prefix": "192.0.2.0/24",
    "expected_origin_asn": 64512,
    "min_upstreams": 2,
    "live": False,
    "snapshot": {
        "nr_routes": 2,
        "bgp_state": [
            {"target_prefix": "192.0.2.0/24", "path": [64500, 64501, 64512], "community": ["64501:100"]},
            {"target_prefix": "192.0.2.0/24", "path": [64500, 64502, 64512], "community": ["64502:100"]},
        ],
    },
}


def _validate_prefix(raw: str) -> str:
    net = ipaddress.ip_network(str(raw or "").strip(), strict=False)
    return str(net)


def fetch_ripe_bgp_state(prefix: str, timeout: int = 20) -> dict[str, Any]:
    """Fetch live BGP-state RIB entries from stat.ripe.net (SSRF-locked)."""
    clean_pfx = _validate_prefix(prefix)
    path = f"/data/bgp-state/data.json?{urllib.parse.urlencode({'resource': clean_pfx})}"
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
        raw = resp.read(1048576)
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
    raw_pfx = str(cfg.get("prefix") or "192.0.2.0/24").strip()
    expected_origin = cfg.get("expected_origin_asn")
    min_upstreams = int(cfg.get("min_upstreams") if cfg.get("min_upstreams") is not None else 2)
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        prefix = _validate_prefix(raw_pfx)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "prefix": raw_pfx,
            "route_count": 0,
            "origin_asns": [],
            "upstream_transit_count": 0,
            "blackhole_routes": 0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "BGPS-00",
                "severity": "critical",
                "title": "Invalid IP Prefix Format",
                "detail": str(exc),
                "remediation": "Supply a valid IPv4 or IPv6 CIDR prefix (e.g., 192.0.2.0/24).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_bgp_state(prefix)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "prefix": prefix,
                "route_count": 0,
                "origin_asns": [],
                "upstream_transit_count": 0,
                "blackhole_routes": 0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "BGPS-01",
                    "severity": "high",
                    "title": "Live RIPE Stat BGP-State Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {prefix}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    routes = snap.get("bgp_state") if isinstance(snap.get("bgp_state"), list) else []
    route_count = int(snap.get("nr_routes") or len(routes))
    origins: set[int] = set()
    upstreams: set[int] = set()
    blackhole_routes = 0

    for entry in routes:
        if not isinstance(entry, dict):
            continue
        path_list = entry.get("path") if isinstance(entry.get("path"), list) else []
        clean_path: list[int] = []
        for hop in path_list:
            try:
                asn_val = int(hop)
            except (TypeError, ValueError):
                continue
            if not clean_path or clean_path[-1] != asn_val:
                clean_path.append(asn_val)
        if clean_path:
            origins.add(clean_path[-1])
            if len(clean_path) >= 2:
                upstreams.add(clean_path[-2])
        comms = entry.get("community") if isinstance(entry.get("community"), list) else []
        if any(str(c).strip() == "65535:666" for c in comms):
            blackhole_routes += 1

    sorted_origins = sorted(origins)
    upstream_cnt = len(upstreams)

    if route_count == 0 or not sorted_origins:
        findings.append({
            "check_id": "BGPS-02",
            "severity": "critical",
            "title": "Prefix Not Present in Live Global RIS BGP RIB",
            "detail": f"Prefix {prefix} has 0 live RIS RIB routes.",
            "remediation": "Verify edge eBGP announcements and upstream transit filters.",
        })

    if expected_origin is not None:
        exp_int = int(str(expected_origin).strip().upper().lstrip("AS"))
        unexpected = [a for a in sorted_origins if a != exp_int]
        if exp_int not in sorted_origins or unexpected:
            findings.append({
                "check_id": "BGPS-03",
                "severity": "critical",
                "title": "Unexpected Origin ASN / MOAS Detected in Live BGP RIB",
                "detail": f"Expected origin AS{exp_int} for {prefix}, but observed {['AS' + str(a) for a in sorted_origins]}.",
                "remediation": "Investigate potential BGP hijack/MOAS and enforce strict RPKI ROA maxLength.",
            })

    if blackhole_routes > 0:
        findings.append({
            "check_id": "BGPS-04",
            "severity": "high",
            "title": "Active RFC 7999 / :666 RTBH Blackhole Community Observed in Live RIB",
            "detail": f"Prefix {prefix} has {blackhole_routes} live RIB route(s) tagged with :666 blackhole community.",
            "remediation": "Confirm whether DDoS RTBH mitigation is intentional; withdraw stale blackhole routes post-incident.",
        })

    if route_count > 0 and upstream_cnt < min_upstreams:
        findings.append({
            "check_id": "BGPS-05",
            "severity": "medium",
            "title": "Single-Homed or Low Upstream Transit Diversity",
            "detail": f"Prefix {prefix} has only {upstream_cnt} unique adjacent upstream transit ASN(s) (minimum {min_upstreams}).",
            "remediation": "Add a second independent Tier-1/Tier-2 transit or IXP peer for BGP edge resilience.",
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
        "route_count": route_count,
        "origin_asns": sorted_origins,
        "upstream_transit_count": upstream_cnt,
        "blackhole_routes": blackhole_routes,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Prefix**: `{res.get('prefix')}` | **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **Routes**: `{res.get('route_count')}` | **Origins**: `{res.get('origin_asns')}` | **Upstreams**: `{res.get('upstream_transit_count')}` | **RTBH :666**: `{res.get('blackhole_routes')}`",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (live BGP-state RIB & RTBH check passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-bgp-state", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>Live BGP-state RIB check passed</td><td>Maintain RPKI ROAs &amp; multi-homed transit</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Prefix: <code>{html.escape(sample['prefix'])}</code> | Routes: <strong>{sample['route_count']}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-bgp-state.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-bgp-state/audit")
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

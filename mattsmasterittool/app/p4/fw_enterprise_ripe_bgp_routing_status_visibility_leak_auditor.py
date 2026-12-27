"""Live Zero-Key RIPE Stat BGP Routing-Status & Global RIS Peer Visibility Auditor.

Queries RIPE Stat's public zero-key routing-status API over HTTPS
(stat.ripe.net/data/routing-status/data.json) to verify global BGP visibility
across RIPE RIS peers, expected origin ASN, and IRR route-object presence for
advertised perimeter CIDRs. Supports deterministic offline snapshots for
air-gapped audits and automated CI verification.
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

MODULE_CODE = "FWV178A"
PAGE_TITLE = "RIPE Stat BGP Routing-Status & Global RIS Peer Visibility Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SC-8/CM-7, MANRS Routing Security, RFC 6811/7115"

COLS_RIPE_BGP_ROUTING_STATUS_VISIBILITY_LEAK = [
    ("prefix", "Advertised Perimeter CIDR Prefix", "text"),
    ("expected_origin_asn", "Expected Origin ASN", "int"),
    ("observed_origins", "Observed BGP Origin ASNs", "list_int"),
    ("ris_peers_seeing", "RIPE RIS Peers Seeing Prefix", "int"),
    ("total_ris_peers", "Total RIPE RIS Peers", "int"),
    ("visibility_pct", "Global RIS Visibility (%)", "num"),
    ("irr_route_objects", "IRR Route Object Registries", "list"),
    ("live_queried", "Live RIPE Stat API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Routing Visibility & Leak Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "prefix": "192.0.2.0/24",
    "expected_origin_asn": 64512,
    "min_visibility_pct": 85.0,
    "require_irr_route_object": True,
    "live": False,
    "snapshot": {
        "visibility": {"v4": {"ris_peers_seeing": 310, "total_ris_peers": 324}},
        "origins": [{"origin": 64512, "route_objects": ["ARIN", "RADB"]}],
    },
}


def _validate_prefix(raw: str) -> str:
    net = ipaddress.ip_network(str(raw or "").strip(), strict=False)
    return str(net)


def fetch_ripe_routing_status(prefix: str, timeout: int = 8) -> dict[str, Any]:
    """Fetch live BGP routing-status from stat.ripe.net (SSRF-locked)."""
    clean_prefix = _validate_prefix(prefix)
    qs = urllib.parse.urlencode({"resource": clean_prefix})
    path = f"/data/routing-status/data.json?{qs}"
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={"User-Agent": "MMIT-Firewall-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(262144)
        if resp.status != 200:
            raise RuntimeError(f"RIPE Stat HTTP {resp.status}")
        payload = json.loads(raw.decode("utf-8", "replace"))
        return payload.get("data") or {}
    finally:
        conn.close()


def audit_ripe_bgp_routing_status(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Evaluate BGP global visibility, origin-ASN consistency, and IRR route objects."""
    cfg = dict(_DEFAULT_SAMPLE)
    if isinstance(payload, dict):
        cfg.update(payload)

    prefix = _validate_prefix(cfg.get("prefix") or "192.0.2.0/24")
    net = ipaddress.ip_network(prefix, strict=False)
    expected_asn = int(cfg.get("expected_origin_asn") or 0)
    min_vis = float(cfg.get("min_visibility_pct") or 85.0)
    require_irr = bool(cfg.get("require_irr_route_object", True))
    want_live = bool(cfg.get("live", False))

    live_queried = False
    live_error = ""
    data: dict[str, Any] = {}
    if want_live:
        try:
            data = fetch_ripe_routing_status(prefix)
            live_queried = True
        except Exception as exc:
            live_error = str(exc)
            data = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}
    else:
        data = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    vis_block = data.get("visibility") if isinstance(data.get("visibility"), dict) else {}
    fam = "v6" if net.version == 6 else "v4"
    fam_vis = vis_block.get(fam) if isinstance(vis_block.get(fam), dict) else {}
    seeing = int(fam_vis.get("ris_peers_seeing") or 0)
    total = int(fam_vis.get("total_ris_peers") or 0)
    vis_pct = round((seeing / total) * 100.0, 2) if total > 0 else 0.0

    origins_raw = data.get("origins") if isinstance(data.get("origins"), list) else []
    observed_origins: list[int] = []
    irr_registries: list[str] = []
    for item in origins_raw:
        if isinstance(item, dict):
            if item.get("origin") is not None:
                try:
                    observed_origins.append(int(item["origin"]))
                except (TypeError, ValueError):
                    pass
            for ro in item.get("route_objects") or []:
                s = str(ro).strip()
                if s and s not in irr_registries:
                    irr_registries.append(s)

    findings: list[dict[str, str]] = []
    if total == 0 or seeing == 0:
        findings.append({
            "id": "BGPV-01",
            "severity": "critical",
            "title": "Prefix Not Visible in Global RIPE RIS Routing Table",
            "detail": f"Prefix {prefix} has 0/{total} RIS peers seeing it (unannounced or blackholed).",
            "remediation": "Verify eBGP neighbor advertisement, outbound prefix-list, and RPKI ROA validity.",
        })
    elif vis_pct < min_vis:
        findings.append({
            "id": "BGPV-02",
            "severity": "high",
            "title": "Degraded Global BGP Visibility Below Policy Threshold",
            "detail": f"Prefix {prefix} visible to {vis_pct}% ({seeing}/{total}) of RIS peers (threshold {min_vis}%).",
            "remediation": "Inspect upstream transit BGP export filters, AS-path prepending, and RPKI invalidation.",
        })

    if expected_asn > 0 and observed_origins and expected_asn not in observed_origins:
        findings.append({
            "id": "BGPV-03",
            "severity": "critical",
            "title": "Origin ASN Mismatch / Potential BGP Hijack",
            "detail": f"Expected AS{expected_asn} for {prefix}, observed {observed_origins}.",
            "remediation": "Investigate unauthorized MOAS/origin announcement and enforce RPKI ROA maxLength.",
        })

    if len(observed_origins) > 1:
        findings.append({
            "id": "BGPV-04",
            "severity": "high",
            "title": "Multiple Origin ASNs (MOAS) Detected",
            "detail": f"Prefix {prefix} announced simultaneously by {observed_origins}.",
            "remediation": "Confirm intentional anycast/DDoS scrubbing MOAS or remediate rogue announcement.",
        })

    if require_irr and not irr_registries:
        findings.append({
            "id": "BGPV-05",
            "severity": "medium",
            "title": "Missing IRR Route / Route6 Object",
            "detail": f"No IRR route objects reported for {prefix}.",
            "remediation": "Register an IRR route/route6 object in ARIN/RIPE/APNIC/RADB alongside RPKI ROA.",
        })

    severities = {f["severity"] for f in findings}
    if "critical" in severities or "high" in severities:
        status = "fail"
    elif "medium" in severities:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "prefix": prefix,
        "expected_origin_asn": expected_asn,
        "observed_origins": observed_origins,
        "ris_peers_seeing": seeing,
        "total_ris_peers": total,
        "visibility_pct": vis_pct,
        "irr_route_objects": irr_registries,
        "live_queried": live_queried,
        "live_error": live_error,
        "status": status,
        "findings": findings,
    }


@router.get("/network/ripe-bgp-routing-status-visibility-leak", response_class=HTMLResponse)
async def ripe_bgp_routing_status_page(request: Request) -> HTMLResponse:
    sample = audit_ripe_bgp_routing_status()
    esc_title = html.escape(PAGE_TITLE)
    rows_html = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['id'])}</th>"
        f"<td>{html.escape(f['title'])}</td>"
        f"<td>{html.escape(f['severity'])}</td>"
        f"<td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>All routing visibility checks passed</td><td>info</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1>"
        f"<p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Sample Prefix: <code>{html.escape(sample['prefix'])}</code> | "
        f"Visibility: <strong>{sample['visibility_pct']}%</strong> "
        f"({sample['ris_peers_seeing']}/{sample['total_ris_peers']} RIS peers) | "
        f"Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th>"
        f"<th scope=\"col\">Severity</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows_html}</tbody></table>"
        f"<p><a href=\"/network/ripe-bgp-routing-status-visibility-leak/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-bgp-routing-status-visibility-leak/export.md", response_class=PlainTextResponse)
async def ripe_bgp_routing_status_md() -> PlainTextResponse:
    sample = audit_ripe_bgp_routing_status()
    lines = [
        f"# {PAGE_TITLE}",
        "",
        f"Standards: {STANDARDS}",
        "",
        f"- Prefix: `{sample['prefix']}`",
        f"- Expected Origin ASN: `AS{sample['expected_origin_asn']}`",
        f"- Observed Origins: `{sample['observed_origins']}`",
        f"- Global RIS Visibility: `{sample['visibility_pct']}%` ({sample['ris_peers_seeing']}/{sample['total_ris_peers']})",
        f"- IRR Route Objects: `{sample['irr_route_objects']}`",
        f"- Status: `{sample['status']}`",
    ]
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/ripe-bgp-routing-status-visibility-leak/audit")
async def ripe_bgp_routing_status_audit_api(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_ripe_bgp_routing_status(payload if isinstance(payload, dict) else {}))


def register(app, T=None):
    app.include_router(router)

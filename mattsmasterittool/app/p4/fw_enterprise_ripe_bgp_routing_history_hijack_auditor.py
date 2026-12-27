"""Live Zero-Key RIPE Stat BGP Routing-History & Origin-ASN Hijack/Churn Auditor.

Queries RIPE NCC's public zero-key RIPE Stat Routing-History API over HTTPS
(stat.ripe.net/data/routing-history/data.json?resource=<prefix>) to inspect
historical and recent BGP origin ASNs, detect unauthorized MOAS / origin-ASN
hijack anomalies, and verify prefix announcement continuity across RIS full-table
peers. Supports deterministic offline snapshots for air-gapped audits and CI.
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

MODULE_CODE = "FWV185A"
PAGE_TITLE = "RIPE Stat BGP Routing-History & Origin-ASN Hijack Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SI-4, RFC 7454 BGP Operations Security, MANRS Route-Hijack Detection"

COLS_RIPE_BGP_ROUTING_HISTORY = [
    ("prefix", "Evaluated BGP Prefix", "text"),
    ("observed_origins", "Observed Origin ASNs", "list_int"),
    ("unauthorized_origins", "Unauthorized / Unexpected Origin ASNs", "list_int"),
    ("timeline_samples", "Total Routing-History Timeline Intervals", "int"),
    ("peak_full_peers", "Peak Full-Table RIS Peers Seeing Prefix", "num"),
    ("live_queried", "Live RIPE Stat Routing-History API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "BGP Routing-History & Hijack Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "prefix": "192.0.2.0/24",
    "allowed_origin_asns": [64512],
    "live": False,
    "snapshot": {
        "resource": "192.0.2.0/24",
        "by_origin": [
            {
                "origin": "64512",
                "prefixes": [
                    {
                        "prefix": "192.0.2.0/24",
                        "timelines": [
                            {"starttime": "2026-12-01T00:00:00", "endtime": "2026-12-27T00:00:00", "full_peers_seeing": 310.5},
                        ],
                    }
                ],
            }
        ],
    },
}


def _validate_prefix(raw: str) -> str:
    return str(ipaddress.ip_network(str(raw or "").strip(), strict=False))


def fetch_ripe_routing_history(prefix: str, starttime: str = "", timeout: int = 12) -> dict[str, Any]:
    """Fetch live BGP routing-history data from stat.ripe.net (SSRF-locked)."""
    clean_pfx = _validate_prefix(prefix)
    params: dict[str, str] = {"resource": clean_pfx, "max_samples": "5"}
    if starttime:
        params["starttime"] = str(starttime).strip()[:32]
    path = f"/data/routing-history/data.json?{urllib.parse.urlencode(params)}"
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
    allowed_raw = cfg.get("allowed_origin_asns")
    allowed_asns: set[int] = set()
    if isinstance(allowed_raw, list):
        for item in allowed_raw:
            try:
                allowed_asns.add(int(str(item).upper().lstrip("AS").strip()))
            except ValueError:
                pass
    starttime = str(cfg.get("starttime") or "").strip()
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        prefix = _validate_prefix(raw_pfx)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "prefix": raw_pfx,
            "observed_origins": [],
            "unauthorized_origins": [],
            "timeline_samples": 0,
            "peak_full_peers": 0.0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "RHIST-00",
                "severity": "critical",
                "title": "Invalid BGP Prefix Format",
                "detail": str(exc),
                "remediation": "Supply a valid IPv4 or IPv6 CIDR prefix (e.g., 192.0.2.0/24).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_routing_history(prefix, starttime=starttime)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "prefix": prefix,
                "observed_origins": [],
                "unauthorized_origins": [],
                "timeline_samples": 0,
                "peak_full_peers": 0.0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "RHIST-01",
                    "severity": "high",
                    "title": "Live RIPE Stat Routing-History Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {prefix}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    by_origin = snap.get("by_origin") if isinstance(snap.get("by_origin"), list) else []
    observed: list[int] = []
    samples = 0
    peak_peers = 0.0

    for entry in by_origin:
        if not isinstance(entry, dict):
            continue
        raw_orig = str(entry.get("origin") or "").upper().lstrip("AS").strip()
        try:
            asn = int(raw_orig)
            if asn not in observed:
                observed.append(asn)
        except ValueError:
            pass
        for pfx_obj in (entry.get("prefixes") if isinstance(entry.get("prefixes"), list) else []):
            if not isinstance(pfx_obj, dict):
                continue
            for tl in (pfx_obj.get("timelines") if isinstance(pfx_obj.get("timelines"), list) else []):
                if not isinstance(tl, dict):
                    continue
                samples += 1
                try:
                    fp = float(tl.get("full_peers_seeing") or 0.0)
                    if fp > peak_peers:
                        peak_peers = fp
                except (TypeError, ValueError):
                    pass

    observed_sorted = sorted(observed)
    unauthorized = sorted(a for a in observed_sorted if allowed_asns and a not in allowed_asns)

    if not observed_sorted or samples == 0:
        findings.append({
            "check_id": "RHIST-02",
            "severity": "critical",
            "title": "No BGP Routing History Observed for Prefix",
            "detail": f"Prefix {prefix} had 0 observed origin ASNs across {samples} timeline intervals.",
            "remediation": "Confirm prefix origination with upstream transit providers and RIS visibility.",
        })

    if unauthorized:
        findings.append({
            "check_id": "RHIST-03",
            "severity": "critical",
            "title": "Unauthorized Origin ASN / Potential BGP Route Hijack Detected",
            "detail": f"Prefix {prefix} was originated by unexpected ASN(s) {unauthorized} (allowed: {sorted(allowed_asns)}).",
            "remediation": "Enforce strict RPKI ROAs with maxLength matching announced prefix and contact transit NOC.",
        })

    if len(observed_sorted) > 1 and not unauthorized:
        findings.append({
            "check_id": "RHIST-04",
            "severity": "medium",
            "title": "Multi-Origin AS (MOAS) Announcement History Detected",
            "detail": f"Prefix {prefix} showed {len(observed_sorted)} distinct origin ASNs ({observed_sorted[:8]}).",
            "remediation": "Validate intentional anycast/migration MOAS and confirm RPKI ROAs cover every valid origin.",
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
        "observed_origins": observed_sorted[:20],
        "unauthorized_origins": unauthorized[:20],
        "timeline_samples": samples,
        "peak_full_peers": round(peak_peers, 2),
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Prefix**: `{res.get('prefix')}` | **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **Observed Origins**: `{res.get('observed_origins')}` | **Unauthorized**: `{res.get('unauthorized_origins')}` | **Peak Peers**: `{res.get('peak_full_peers')}`",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (origin-ASN routing history clean).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-bgp-routing-history", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>Origin-ASN routing history clean</td><td>Maintain RPKI ROAs and IRR route objects</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Prefix: <code>{html.escape(sample['prefix'])}</code> | Peak Peers: <strong>{sample['peak_full_peers']}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-bgp-routing-history.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-bgp-routing-history/audit")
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

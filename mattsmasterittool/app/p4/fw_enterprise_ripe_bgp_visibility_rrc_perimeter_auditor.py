"""Live Zero-Key RIPE Stat Global RIS RRC Visibility & BGP Blackhole Auditor.

Queries RIPE NCC's public zero-key RIPE Stat Visibility API over HTTPS
(stat.ripe.net/data/visibility/data.json?resource=<prefix>) to measure global
RIS Route Collector (RRC) full-table peer visibility, detect partial BGP
blackholes or regional route partitioning, and verify perimeter prefix
reachability across RRCs. Supports deterministic offline snapshots for
air-gapped audits and CI.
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

MODULE_CODE = "FWV184A"
PAGE_TITLE = "RIPE Stat Global RIS RRC Visibility & BGP Blackhole Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SC-5, RFC 7454 BGP Operations Security, MANRS Global Routing Resilience"

COLS_RIPE_BGP_VISIBILITY_RRC = [
    ("prefix", "Evaluated BGP Prefix", "text"),
    ("rrc_count", "Total RIS Collectors Evaluated", "int"),
    ("full_table_peers", "Total Full-Table RIS Peers", "int"),
    ("blind_peers", "Full-Table Peers Not Seeing Prefix", "int"),
    ("visibility_pct", "Global Full-Table Visibility (%)", "num"),
    ("blind_rrcs", "RRCs with Missing Peer Visibility", "list"),
    ("live_queried", "Live RIPE Stat Visibility API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "BGP Visibility & Blackhole Findings", "list"),
]

_DEFAULT_SAMPLE = {
    "prefix": "192.0.2.0/24",
    "min_visibility_pct": 95.0,
    "min_rrcs": 2,
    "live": False,
    "snapshot": {
        "resource": "192.0.2.0/24",
        "visibilities": [
            {
                "probe": {"name": "RRC00", "city": "Amsterdam", "country": "NL"},
                "ipv4_full_table_peer_count": 40,
                "ipv4_full_table_peers_not_seeing": [],
                "ipv6_full_table_peer_count": 0,
                "ipv6_full_table_peers_not_seeing": [],
            },
            {
                "probe": {"name": "RRC01", "city": "London", "country": "GB"},
                "ipv4_full_table_peer_count": 35,
                "ipv4_full_table_peers_not_seeing": [],
                "ipv6_full_table_peer_count": 0,
                "ipv6_full_table_peers_not_seeing": [],
            },
        ],
    },
}


def _validate_prefix(raw: str) -> str:
    net = ipaddress.ip_network(str(raw or "").strip(), strict=False)
    return str(net)


def fetch_ripe_visibility(prefix: str, timeout: int = 12) -> dict[str, Any]:
    """Fetch live RIS RRC visibility data from stat.ripe.net (SSRF-locked)."""
    clean_pfx = _validate_prefix(prefix)
    qs = urllib.parse.urlencode({"resource": clean_pfx})
    path = f"/data/visibility/data.json?{qs}"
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
    min_vis = float(cfg.get("min_visibility_pct") if cfg.get("min_visibility_pct") is not None else 95.0)
    min_rrcs = max(1, int(cfg.get("min_rrcs") or 2))
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        prefix = _validate_prefix(raw_pfx)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "prefix": raw_pfx,
            "rrc_count": 0,
            "full_table_peers": 0,
            "blind_peers": 0,
            "visibility_pct": 0.0,
            "blind_rrcs": [],
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "VIS-00",
                "severity": "critical",
                "title": "Invalid BGP Prefix Format",
                "detail": str(exc),
                "remediation": "Supply a valid IPv4 or IPv6 CIDR prefix (e.g., 192.0.2.0/24).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_visibility(prefix)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "prefix": prefix,
                "rrc_count": 0,
                "full_table_peers": 0,
                "blind_peers": 0,
                "visibility_pct": 0.0,
                "blind_rrcs": [],
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "VIS-01",
                    "severity": "high",
                    "title": "Live RIPE Stat Visibility Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {prefix}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    vis_list = snap.get("visibilities") if isinstance(snap.get("visibilities"), list) else []
    total_peers = 0
    blind_peers = 0
    blind_rrcs: list[str] = []

    for entry in vis_list:
        if not isinstance(entry, dict):
            continue
        probe = entry.get("probe") if isinstance(entry.get("probe"), dict) else {}
        rrc_name = str(probe.get("name") or "RRC?").strip()
        v4_tot = int(entry.get("ipv4_full_table_peer_count") or 0)
        v6_tot = int(entry.get("ipv6_full_table_peer_count") or 0)
        v4_miss = entry.get("ipv4_full_table_peers_not_seeing")
        v6_miss = entry.get("ipv6_full_table_peers_not_seeing")
        miss_cnt = (len(v4_miss) if isinstance(v4_miss, list) else 0) + (len(v6_miss) if isinstance(v6_miss, list) else 0)
        total_peers += v4_tot + v6_tot
        blind_peers += miss_cnt
        if miss_cnt > 0 and rrc_name not in blind_rrcs:
            blind_rrcs.append(rrc_name)

    rrc_count = len(vis_list)
    visible_peers = max(0, total_peers - blind_peers)
    vis_pct = round((100.0 * visible_peers / total_peers), 2) if total_peers > 0 else 0.0

    if rrc_count == 0 or total_peers == 0:
        findings.append({
            "check_id": "VIS-02",
            "severity": "critical",
            "title": "Prefix Invisible Across Global RIS Route Collectors",
            "detail": f"Prefix {prefix} reported 0 full-table RIS peers across {rrc_count} RRCs (total blackhole or unannounced).",
            "remediation": "Verify upstream BGP announcement, RPKI ROA validity, and IRR route-object registration.",
        })
    elif vis_pct < min_vis:
        sev = "critical" if vis_pct < 75.0 else "high"
        findings.append({
            "check_id": "VIS-03",
            "severity": sev,
            "title": "Partial BGP Blackhole / Degraded Global RIS Visibility",
            "detail": f"Prefix {prefix} visible to {vis_pct}% ({visible_peers}/{total_peers}) of full-table RIS peers (threshold {min_vis}%).",
            "remediation": "Inspect transit-provider prefix filters, RPKI invalid drops, and regional IXP route-server rejections.",
        })

    if 0 < rrc_count < min_rrcs:
        findings.append({
            "check_id": "VIS-04",
            "severity": "medium",
            "title": "Low RIS Collector Sample Coverage",
            "detail": f"Only {rrc_count} RIS collectors returned visibility data (minimum expected: {min_rrcs}).",
            "remediation": "Verify multi-homed transit announcements across regional IXPs.",
        })

    if blind_rrcs and vis_pct >= min_vis:
        findings.append({
            "check_id": "VIS-05",
            "severity": "medium",
            "title": "Isolated RIS Collector Blind Spots Detected",
            "detail": f"{blind_peers} peer(s) across {', '.join(blind_rrcs[:8])} did not see {prefix}.",
            "remediation": "Monitor affected regional RRCs for localized route-filtering or session flaps.",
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
        "rrc_count": rrc_count,
        "full_table_peers": total_peers,
        "blind_peers": blind_peers,
        "visibility_pct": vis_pct,
        "blind_rrcs": blind_rrcs[:16],
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Prefix**: `{res.get('prefix')}` | **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **RIS Collectors**: `{res.get('rrc_count')}` | **Full-Table Visibility**: `{res.get('visibility_pct')}%` (`{res.get('full_table_peers')}` peers, `{res.get('blind_peers')}` blind)",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (global RIS RRC visibility healthy).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-bgp-visibility-rrc", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>Global RIS RRC visibility healthy</td><td>Maintain multi-homed BGP & RPKI hygiene</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Prefix: <code>{html.escape(sample['prefix'])}</code> | Visibility: <strong>{sample['visibility_pct']}%</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-bgp-visibility-rrc.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-bgp-visibility-rrc/audit")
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

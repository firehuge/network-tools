"""Live Zero-Key RIPE Stat Country-ASNs National Routing Footprint & Peer-ASN Auditor.

Queries RIPE NCC's public zero-key RIPE Stat Country-ASNs API over HTTPS
(stat.ripe.net/data/country-asns/data.json?resource=<cc>&lod=1) to verify
national registered vs actively routed ASN counts and validate whether
expected perimeter BGP peer ASNs are actively routed under their claimed
country jurisdiction. Supports deterministic offline snapshots for air-gapped
audits and CI.
"""
from __future__ import annotations

import html
import http.client
import json
import re
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV187A"
PAGE_TITLE = "RIPE Stat Country-ASNs National Routing Footprint & Peer-ASN Auditor"
STANDARDS = "NIST SP 800-53 SC-7/PM-16, RFC 7454 BGP Operations Security, Sovereign Peer Verification"

COLS_RIPE_COUNTRY_ASNS_EDGE = [
    ("country", "Evaluated ISO-3166 Alpha-2 Country Code", "text"),
    ("registered_asns", "Registered National ASN Count", "int"),
    ("routed_asns", "Actively Routed National ASN Count", "int"),
    ("routed_ratio_pct", "Routed-to-Registered ASN Ratio (%)", "num"),
    ("missing_peer_asns", "Expected Peer ASNs Not Routed in Country", "list_int"),
    ("live_queried", "Live RIPE Stat Country-ASNs API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "National ASN Footprint & Peer Findings", "list"),
]

_CC_RE = re.compile(r"^[A-Z]{2}$")
_ASN_SINGLE_RE = re.compile(r"AsnSingle\((\d+)\)")

_DEFAULT_SAMPLE = {
    "country": "LU",
    "expected_peer_asns": [64512],
    "min_routed_ratio_pct": 50.0,
    "live": False,
    "snapshot": {
        "countries": [{
            "resource": "lu",
            "stats": {"registered": 100, "routed": 82},
            "routed": "{AsnSingle(64512), AsnSingle(64513)}",
            "non_routed": "{AsnSingle(64514)}",
        }],
    },
}


def _validate_cc(raw: str) -> str:
    cc = str(raw or "").strip().upper()
    if not _CC_RE.match(cc):
        raise ValueError(f"Invalid ISO-3166 alpha-2 country code: {raw!r}")
    return cc


def _parse_asn_set(raw_val: Any) -> set[int]:
    if isinstance(raw_val, list):
        out: set[int] = set()
        for item in raw_val:
            try:
                out.add(int(str(item).upper().lstrip("AS").strip()))
            except ValueError:
                pass
        return out
    if isinstance(raw_val, str):
        return {int(m) for m in _ASN_SINGLE_RE.findall(raw_val)}
    return set()


def fetch_ripe_country_asns(country: str, timeout: int = 12) -> dict[str, Any]:
    """Fetch live country-asns footprint from stat.ripe.net (SSRF-locked)."""
    cc = _validate_cc(country)
    path = f"/data/country-asns/data.json?{urllib.parse.urlencode({'resource': cc, 'lod': '1'})}"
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
        raw = resp.read(2097152)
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
    raw_cc = str(cfg.get("country") or "LU").strip()
    min_ratio = float(cfg.get("min_routed_ratio_pct") if cfg.get("min_routed_ratio_pct") is not None else 50.0)
    expected_raw = cfg.get("expected_peer_asns")
    expected_asns: list[int] = []
    if isinstance(expected_raw, list):
        for x in expected_raw:
            try:
                expected_asns.append(int(str(x).upper().lstrip("AS").strip()))
            except ValueError:
                pass
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        cc = _validate_cc(raw_cc)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "country": raw_cc,
            "registered_asns": 0,
            "routed_asns": 0,
            "routed_ratio_pct": 0.0,
            "missing_peer_asns": [],
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "CASN-00",
                "severity": "critical",
                "title": "Invalid ISO-3166 Country Code",
                "detail": str(exc),
                "remediation": "Provide a 2-letter uppercase ISO-3166 country code (e.g., US, LU, DE).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_country_asns(cc)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "country": cc,
                "registered_asns": 0,
                "routed_asns": 0,
                "routed_ratio_pct": 0.0,
                "missing_peer_asns": [],
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "CASN-01",
                    "severity": "high",
                    "title": "Live RIPE Stat Country-ASNs Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {cc}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    countries_list = snap.get("countries") if isinstance(snap.get("countries"), list) else []
    entry = countries_list[0] if countries_list and isinstance(countries_list[0], dict) else {}
    stats = entry.get("stats") if isinstance(entry.get("stats"), dict) else {}
    registered = int(stats.get("registered") or 0)
    routed = int(stats.get("routed") or 0)
    routed_set = _parse_asn_set(entry.get("routed"))
    ratio = round((100.0 * routed / registered), 2) if registered > 0 else 0.0
    missing_peers = sorted(a for a in set(expected_asns) if a not in routed_set)

    if registered == 0 or routed == 0:
        findings.append({
            "check_id": "CASN-02",
            "severity": "critical",
            "title": "No Routed National ASNs Returned",
            "detail": f"Country {cc} returned registered={registered}, routed={routed} ASNs.",
            "remediation": "Verify ISO-3166 country code and national RIR delegation status.",
        })

    if missing_peers:
        findings.append({
            "check_id": "CASN-03",
            "severity": "high",
            "title": "Expected Perimeter Peer ASN Not Routed in Claimed Country",
            "detail": f"Peer ASN(s) {missing_peers} are not actively routed under country {cc} in RIPE Stat.",
            "remediation": "Confirm partner BGP peer jurisdiction, RPKI ROA, and sovereign-routing policy before peering.",
        })

    if registered > 0 and ratio < min_ratio:
        findings.append({
            "check_id": "CASN-04",
            "severity": "medium",
            "title": "Low National Routed-to-Registered ASN Ratio",
            "detail": f"Country {cc} routed ratio is {ratio}% ({routed}/{registered}), below {min_ratio}% threshold.",
            "remediation": "Review stale or unrouted partner ASNs in BGP prefix-list automation.",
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
        "country": cc,
        "registered_asns": registered,
        "routed_asns": routed,
        "routed_ratio_pct": ratio,
        "missing_peer_asns": missing_peers,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **Country**: `{res.get('country')}` | **Status**: `{res.get('status')}` | **Live Queried**: `{res.get('live_queried')}`",
        f"- **ASNs**: `{res.get('routed_asns')}` routed / `{res.get('registered_asns')}` registered (`{res.get('routed_ratio_pct')}%`) | **Missing Peers**: `{res.get('missing_peer_asns')}`",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (national ASN footprint and peer verification passed).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} *Remediation*: {f['remediation']}")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-country-asns-edge", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>National ASN footprint checks passed</td><td>Maintain sovereign BGP peer validation</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Country: <code>{html.escape(sample['country'])}</code> | Routed: <strong>{sample['routed_asns']}/{sample['registered_asns']}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-country-asns-edge.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-country-asns-edge/audit")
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

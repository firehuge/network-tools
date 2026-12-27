"""Live Zero-Key RIPE Stat AS-Neighbours Transit Peer & Route-Leak Auditor.

Queries RIPE Stat's public zero-key asn-neighbours API over HTTPS
(stat.ripe.net/data/asn-neighbours/data.json) to audit observed upstream (left),
downstream (right), and uncertain BGP neighbour ASNs against an enterprise's
approved transit-provider and customer-cone policy. Supports deterministic
offline snapshots for air-gapped audits and CI.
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

MODULE_CODE = "FWV179A"
PAGE_TITLE = "RIPE Stat AS-Neighbours Transit Peer & Route-Leak Auditor"
STANDARDS = "NIST SP 800-53 SC-7/CM-7, RFC 7908 BGP Route Leaks, RFC 9234 OTC, MANRS"

COLS_RIPE_ASN_NEIGHBOURS_TRANSIT_LEAK = [
    ("asn", "Target Autonomous System Number", "text"),
    ("left_count", "Upstream / Transit Neighbours (left)", "int"),
    ("right_count", "Downstream / Customer Neighbours (right)", "int"),
    ("uncertain_count", "Uncertain Relationship Neighbours", "int"),
    ("unexpected_upstreams", "Unauthorized Upstream Transit ASNs", "list_int"),
    ("live_queried", "Live RIPE Stat API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Transit Peer & Route-Leak Findings", "list"),
]

_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.I)

_DEFAULT_SAMPLE = {
    "asn": "AS64512",
    "approved_upstreams": [64513, 64514],
    "stub_as": True,
    "min_upstreams": 2,
    "live": False,
    "snapshot": {
        "neighbour_counts": {"left": 2, "right": 0, "unique": 2, "uncertain": 0},
        "neighbours": [
            {"asn": 64513, "type": "left", "power": 250},
            {"asn": 64514, "type": "left", "power": 210},
        ],
    },
}


def _normalize_asn(raw: str) -> str:
    m = _ASN_RE.match(str(raw or "").strip())
    if not m:
        raise ValueError("Invalid ASN format")
    num = int(m.group(1))
    if num < 1 or num > 4294967295:
        raise ValueError("ASN out of 32-bit range")
    return f"AS{num}"


def fetch_ripe_asn_neighbours(asn: str, timeout: int = 10) -> dict[str, Any]:
    """Fetch live AS-neighbours from stat.ripe.net (SSRF-locked, 2 MiB bounded)."""
    clean_asn = _normalize_asn(asn)
    qs = urllib.parse.urlencode({"resource": clean_asn})
    path = f"/data/asn-neighbours/data.json?{qs}"
    conn = http.client.HTTPSConnection("stat.ripe.net", timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={"User-Agent": "MMIT-Firewall-Audit/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(2 * 1024 * 1024)
        if resp.status != 200:
            raise RuntimeError(f"RIPE Stat HTTP {resp.status}")
        payload = json.loads(raw.decode("utf-8", "replace"))
        return payload.get("data") or {}
    finally:
        conn.close()


def audit_ripe_asn_neighbours(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Audit observed BGP AS-neighbours for route-leak risk, single-homing, and rogue upstreams."""
    cfg = dict(_DEFAULT_SAMPLE)
    if isinstance(payload, dict):
        cfg.update(payload)

    asn = _normalize_asn(cfg.get("asn") or "AS64512")
    approved_up = {int(x) for x in (cfg.get("approved_upstreams") or [])}
    stub_as = bool(cfg.get("stub_as", True))
    min_up = int(cfg.get("min_upstreams") or 2)
    want_live = bool(cfg.get("live", False))

    live_queried = False
    live_error = ""
    if want_live:
        try:
            data = fetch_ripe_asn_neighbours(asn)
            live_queried = True
        except Exception as exc:
            live_error = str(exc)
            data = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}
    else:
        data = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    counts = data.get("neighbour_counts") if isinstance(data.get("neighbour_counts"), dict) else {}
    neighbours = data.get("neighbours") if isinstance(data.get("neighbours"), list) else []

    left_asns: list[int] = []
    right_asns: list[int] = []
    uncertain_asns: list[int] = []
    for n in neighbours:
        if not isinstance(n, dict) or n.get("asn") is None:
            continue
        try:
            n_asn = int(n["asn"])
        except (TypeError, ValueError):
            continue
        ntype = str(n.get("type") or "").lower()
        if ntype == "left":
            left_asns.append(n_asn)
        elif ntype == "right":
            right_asns.append(n_asn)
        else:
            uncertain_asns.append(n_asn)

    left_count = int(counts.get("left") if counts.get("left") is not None else len(left_asns))
    right_count = int(counts.get("right") if counts.get("right") is not None else len(right_asns))
    uncertain_count = int(
        counts.get("uncertain") if counts.get("uncertain") is not None else len(uncertain_asns)
    )
    unexpected_upstreams = sorted({a for a in left_asns if approved_up and a not in approved_up})

    findings: list[dict[str, str]] = []
    if stub_as and right_count > 0:
        findings.append({
            "id": "ASNN-01",
            "severity": "critical",
            "title": "Stub AS Advertising Downstream Transit (Potential RFC 7908 Route Leak)",
            "detail": f"{asn} is marked stub_as=True but shows {right_count} downstream (right) neighbour(s).",
            "remediation": "Enforce RFC 9234 BGP Only-to-Customer (OTC) and strict outbound prefix-lists to block transit leaks.",
        })
    if unexpected_upstreams:
        findings.append({
            "id": "ASNN-02",
            "severity": "high",
            "title": "Unauthorized Upstream Transit Provider Observed",
            "detail": f"{asn} observed unapproved upstream ASN(s): {unexpected_upstreams}.",
            "remediation": "Verify eBGP sessions, IRR aut-num import/export policy, and revoke rogue transit announcements.",
        })
    if left_count < min_up:
        findings.append({
            "id": "ASNN-03",
            "severity": "high",
            "title": "Insufficient Upstream Transit Redundancy (Single-Homed Risk)",
            "detail": f"{asn} has {left_count} upstream peer(s), below required minimum {min_up}.",
            "remediation": "Dual-home perimeter eBGP across at least two diverse Tier-1/Tier-2 upstream transit ASNs.",
        })
    if uncertain_count > 0:
        findings.append({
            "id": "ASNN-04",
            "severity": "medium",
            "title": "Uncertain BGP Peering Relationship Observed",
            "detail": f"{asn} has {uncertain_count} neighbour(s) with unclassified peering relationship.",
            "remediation": "Publish accurate RPSL aut-num policy in IRR and PeeringDB to clarify peering vs transit.",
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
        "asn": asn,
        "left_count": left_count,
        "right_count": right_count,
        "uncertain_count": uncertain_count,
        "unexpected_upstreams": unexpected_upstreams,
        "live_queried": live_queried,
        "live_error": live_error,
        "status": status,
        "findings": findings,
    }


@router.get("/network/ripe-asn-neighbours-transit-leak", response_class=HTMLResponse)
async def ripe_asn_neighbours_page(request: Request) -> HTMLResponse:
    sample = audit_ripe_asn_neighbours()
    esc_title = html.escape(PAGE_TITLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['id'])}</th>"
        f"<td>{html.escape(f['title'])}</td>"
        f"<td>{html.escape(f['severity'])}</td>"
        f"<td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>All AS-neighbour transit checks passed</td><td>info</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1>"
        f"<p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Sample ASN: <code>{html.escape(sample['asn'])}</code> | "
        f"Upstreams: <strong>{sample['left_count']}</strong> | "
        f"Downstreams: <strong>{sample['right_count']}</strong> | "
        f"Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th>"
        f"<th scope=\"col\">Severity</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"<p><a href=\"/network/ripe-asn-neighbours-transit-leak/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-asn-neighbours-transit-leak/export.md", response_class=PlainTextResponse)
async def ripe_asn_neighbours_md() -> PlainTextResponse:
    sample = audit_ripe_asn_neighbours()
    lines = [
        f"# {PAGE_TITLE}",
        "",
        f"Standards: {STANDARDS}",
        "",
        f"- ASN: `{sample['asn']}`",
        f"- Upstream Neighbours (left): `{sample['left_count']}`",
        f"- Downstream Neighbours (right): `{sample['right_count']}`",
        f"- Uncertain Neighbours: `{sample['uncertain_count']}`",
        f"- Status: `{sample['status']}`",
    ]
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/ripe-asn-neighbours-transit-leak/audit")
async def ripe_asn_neighbours_audit_api(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_ripe_asn_neighbours(payload if isinstance(payload, dict) else {}))


def register(app, T=None):
    app.include_router(router)

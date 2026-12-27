"""Live Zero-Key RIPE Stat Atlas-Probes Synthetic Visibility & Dual-Stack Auditor.

Queries RIPE NCC's public zero-key RIPE Stat Atlas-Probes API over HTTPS
(stat.ripe.net/data/atlas-probes/data.json?resource=AS<n>) to measure live
external synthetic-monitoring probe coverage (connected probes, RIPE Atlas
anchors, IPv4/IPv6 dual-stack probe presence) for perimeter BGP/edge visibility.
Supports deterministic offline snapshots for air-gapped CI.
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

MODULE_CODE = "FWV198A"
PAGE_TITLE = "RIPE Stat Atlas-Probes Synthetic Visibility & Dual-Stack Auditor"
STANDARDS = "NIST SP 800-53 SI-4/SC-7, Continuous External Perimeter Reachability Telemetry"

COLS_RIPE_ATLAS_PROBES = [
    ("asn", "Evaluated Autonomous System Number", "text"),
    ("total_probes", "Total Registered RIPE Atlas Probes", "int"),
    ("connected_probes", "Currently Connected RIPE Atlas Probes", "int"),
    ("anchor_count", "Active RIPE Atlas Anchors", "int"),
    ("ipv6_capable_probes", "IPv6-Capable Probes Observed", "int"),
    ("live_queried", "Live RIPE Stat Atlas-Probes API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "Synthetic Visibility & Probe Coverage Findings", "list"),
]

_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.I)

_DEFAULT_SAMPLE = {
    "asn": "AS64512",
    "min_connected": 2,
    "require_ipv6_probe": True,
    "live": False,
    "snapshot": {
        "probes": [
            {"status_name": "Connected", "is_anchor": True, "tags": ["system-ipv4-capable", "system-ipv6-capable"]},
            {"status_name": "Connected", "is_anchor": False, "tags": ["system-ipv4-capable", "system-ipv6-capable"]},
        ]
    },
}


def _normalize_asn(raw: str) -> str:
    m = _ASN_RE.match(str(raw or "").strip())
    if not m:
        raise ValueError(f"Invalid ASN: {raw!r}")
    num = int(m.group(1))
    if num <= 0 or num > 4294967295:
        raise ValueError(f"ASN out of 32-bit range: {num}")
    return f"AS{num}"


def fetch_ripe_atlas_probes(asn: str, timeout: int = 20) -> dict[str, Any]:
    """Fetch live Atlas probe coverage from stat.ripe.net (SSRF-locked)."""
    clean_asn = _normalize_asn(asn)
    path = f"/data/atlas-probes/data.json?{urllib.parse.urlencode({'resource': clean_asn})}"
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
    raw_asn = str(cfg.get("asn") or "AS64512").strip()
    min_connected = int(cfg.get("min_connected") if cfg.get("min_connected") is not None else 1)
    require_ipv6_probe = bool(cfg.get("require_ipv6_probe", True))
    live = bool(cfg.get("live", False))
    findings: list[dict[str, str]] = []

    try:
        asn = _normalize_asn(raw_asn)
    except ValueError as exc:
        return {
            "module": MODULE_CODE,
            "asn": raw_asn,
            "total_probes": 0,
            "connected_probes": 0,
            "anchor_count": 0,
            "ipv6_capable_probes": 0,
            "live_queried": False,
            "status": "fail",
            "findings": [{
                "check_id": "ATLP-00",
                "severity": "critical",
                "title": "Invalid ASN Format",
                "detail": str(exc),
                "remediation": "Supply a valid 16-bit or 32-bit ASN (e.g., AS3333).",
            }],
        }

    live_queried = False
    if live:
        try:
            snap = fetch_ripe_atlas_probes(asn)
            live_queried = True
        except Exception as exc:
            return {
                "module": MODULE_CODE,
                "asn": asn,
                "total_probes": 0,
                "connected_probes": 0,
                "anchor_count": 0,
                "ipv6_capable_probes": 0,
                "live_queried": False,
                "status": "fail",
                "findings": [{
                    "check_id": "ATLP-01",
                    "severity": "high",
                    "title": "Live RIPE Stat Atlas-Probes Query Failed",
                    "detail": f"Unable to query stat.ripe.net for {asn}: {exc}",
                    "remediation": "Verify outbound HTTPS egress to stat.ripe.net or supply an offline snapshot.",
                }],
            }
    else:
        snap = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    probes = snap.get("probes") if isinstance(snap.get("probes"), list) else []
    total_probes = len(probes)
    connected = 0
    anchors = 0
    ipv6_capable = 0

    for p in probes:
        if not isinstance(p, dict):
            continue
        is_conn = str(p.get("status_name") or "").strip().lower() == "connected" or p.get("status") == 1
        if is_conn:
            connected += 1
            if p.get("is_anchor"):
                anchors += 1
        tags = p.get("tags") if isinstance(p.get("tags"), list) else []
        if p.get("prefix_v6") or any("ipv6" in str(t).lower() for t in tags):
            ipv6_capable += 1

    if total_probes == 0:
        findings.append({
            "check_id": "ATLP-02",
            "severity": "high",
            "title": "Zero External RIPE Atlas Telemetry Probes in ASN",
            "detail": f"{asn} has 0 registered RIPE Atlas probes for external reachability visibility.",
            "remediation": "Deploy at least one software RIPE Atlas probe or synthetic vantage point per edge ASN.",
        })
    elif connected < min_connected:
        findings.append({
            "check_id": "ATLP-03",
            "severity": "high",
            "title": "Connected RIPE Atlas Probe Count Below Minimum Threshold",
            "detail": f"{asn} has {connected} connected probe(s) out of {total_probes} (minimum required: {min_connected}).",
            "remediation": "Restore disconnected telemetry probes or verify firewall outbound controller port allowlists.",
        })

    if require_ipv6_probe and total_probes > 0 and ipv6_capable == 0:
        findings.append({
            "check_id": "ATLP-04",
            "severity": "medium",
            "title": "No IPv6-Capable Synthetic Telemetry Probes Observed",
            "detail": f"{asn} probes lack IPv6 reachability tags/prefixes.",
            "remediation": "Enable dual-stack IPv6 measurement telemetry on perimeter monitoring probes.",
        })

    if any(f["severity"] in ("critical", "high") for f in findings):
        status = "fail"
    elif findings:
        status = "warn"
    else:
        status = "pass"

    return {
        "module": MODULE_CODE,
        "asn": asn,
        "total_probes": total_probes,
        "connected_probes": connected,
        "anchor_count": anchors,
        "ipv6_capable_probes": ipv6_capable,
        "live_queried": live_queried,
        "status": status,
        "findings": findings,
    }


def render_markdown(res: dict[str, Any]) -> str:
    lines = [
        f"# {PAGE_TITLE} ({MODULE_CODE})",
        f"- **ASN**: `{res.get('asn')}` | **Connected**: `{res.get('connected_probes')}/{res.get('total_probes')}` | **Anchors**: `{res.get('anchor_count')}` | **IPv6 Probes**: `{res.get('ipv6_capable_probes')}`",
        f"- **Status**: `{res.get('status')}` | **Live**: `{res.get('live_queried')}` | **Standards**: {STANDARDS}",
        "",
        "## Findings",
    ]
    if not res.get("findings"):
        lines.append("- None (external synthetic probe visibility verified).")
    else:
        for f in res["findings"]:
            lines.append(f"- **[{f['severity'].upper()}] {f['check_id']} — {f['title']}**: {f['detail']} ({f['remediation']})")
    return "\n".join(lines) + "\n"


@router.get("/network/ripe-atlas-probes", response_class=HTMLResponse)
async def ui_page(request: Request) -> HTMLResponse:
    sample = audit_policy(_DEFAULT_SAMPLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['check_id'])}</th><td>{html.escape(f['severity'])}</td><td>{html.escape(f['title'])}</td><td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>info</td><td>Atlas probe coverage verified</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{html.escape(PAGE_TITLE)}</title></head>"
        f"<body><h1>{html.escape(PAGE_TITLE)}</h1><p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>ASN: <code>{html.escape(sample['asn'])}</code> | Connected: <strong>{sample['connected_probes']}/{sample['total_probes']}</strong> | Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Severity</th><th scope=\"col\">Title</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table></body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-atlas-probes.md", response_class=PlainTextResponse)
async def ui_markdown(request: Request) -> PlainTextResponse:
    return PlainTextResponse(render_markdown(audit_policy(_DEFAULT_SAMPLE)), media_type="text/markdown")


@router.post("/api/v1/network/ripe-atlas-probes/audit")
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

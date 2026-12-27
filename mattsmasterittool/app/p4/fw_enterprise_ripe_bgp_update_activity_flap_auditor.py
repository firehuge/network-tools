"""Live Zero-Key RIPE Stat BGP Update-Activity & Route-Flap Instability Auditor.

Queries RIPE Stat's public zero-key bgp-update-activity API over HTTPS
(stat.ripe.net/data/bgp-update-activity/data.json) to measure BGP announcement
and withdrawal churn across recent sampling buckets for a perimeter CIDR or
ASN, flagging route-flapping, withdrawal storms, and transit instability.
Supports deterministic offline snapshots for air-gapped audits and CI.
"""
from __future__ import annotations

import html
import http.client
import ipaddress
import json
import re
import urllib.parse
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

router = APIRouter()

MODULE_CODE = "FWV181A"
PAGE_TITLE = "RIPE Stat BGP Update-Activity & Route-Flap Instability Auditor"
STANDARDS = "NIST SP 800-53 SC-7/SI-4/CP-8, RFC 2439/7196 Route Flap Damping, MANRS"

COLS_RIPE_BGP_UPDATE_ACTIVITY_FLAP = [
    ("resource", "Evaluated Perimeter CIDR or ASN", "text"),
    ("sample_buckets", "Sampling Buckets Evaluated", "int"),
    ("total_announcements", "Total BGP Announcements Observed", "int"),
    ("total_withdrawals", "Total BGP Withdrawals Observed", "int"),
    ("peak_bucket_churn", "Peak Single-Bucket Churn (Ann+Wdr)", "int"),
    ("live_queried", "Live RIPE Stat API Queried", "bool"),
    ("status", "Audit Status (pass/warn/fail)", "enum"),
    ("findings", "BGP Route-Flap & Churn Findings", "list"),
]

_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.I)

_DEFAULT_SAMPLE = {
    "resource": "192.0.2.0/24",
    "max_peak_churn": 250,
    "max_total_withdrawals": 150,
    "live": False,
    "snapshot": {
        "updates": [
            {"announcements": 8, "withdrawals": 1, "starttime": "2026-12-27T00:00:00"},
            {"announcements": 10, "withdrawals": 0, "starttime": "2026-12-27T01:00:00"},
        ]
    },
}


def _validate_resource(raw: str) -> str:
    s = str(raw or "").strip()
    m = _ASN_RE.match(s)
    if m:
        num = int(m.group(1))
        if 1 <= num <= 4294967295:
            return f"AS{num}"
        raise ValueError("ASN out of range")
    return str(ipaddress.ip_network(s, strict=False))


def fetch_ripe_bgp_update_activity(resource: str, timeout: int = 10) -> dict[str, Any]:
    """Fetch live BGP update-activity from stat.ripe.net (SSRF-locked)."""
    clean = _validate_resource(resource)
    qs = urllib.parse.urlencode({"resource": clean})
    path = f"/data/bgp-update-activity/data.json?{qs}"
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


def audit_ripe_bgp_update_activity(payload: dict[str, Any] | None = None) -> dict[str, Any]:
    """Audit BGP announcement/withdrawal churn for route-flapping and withdrawal storms."""
    cfg = dict(_DEFAULT_SAMPLE)
    if isinstance(payload, dict):
        cfg.update(payload)

    resource = _validate_resource(cfg.get("resource") or "192.0.2.0/24")
    max_peak = int(cfg.get("max_peak_churn") or 250)
    max_wdr = int(cfg.get("max_total_withdrawals") or 150)
    want_live = bool(cfg.get("live", False))

    live_queried = False
    live_error = ""
    if want_live:
        try:
            data = fetch_ripe_bgp_update_activity(resource)
            live_queried = True
        except Exception as exc:
            live_error = str(exc)
            data = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}
    else:
        data = cfg.get("snapshot") if isinstance(cfg.get("snapshot"), dict) else {}

    updates = data.get("updates") if isinstance(data.get("updates"), list) else []
    total_ann = 0
    total_wdr = 0
    peak_churn = 0
    withdrawal_heavy_buckets = 0

    for u in updates:
        if not isinstance(u, dict):
            continue
        ann = int(u.get("announcements") or 0)
        wdr = int(u.get("withdrawals") or 0)
        total_ann += ann
        total_wdr += wdr
        churn = ann + wdr
        if churn > peak_churn:
            peak_churn = churn
        if wdr > ann and wdr >= 25:
            withdrawal_heavy_buckets += 1

    findings: list[dict[str, str]] = []
    if not updates:
        findings.append({
            "id": "FLAP-01",
            "severity": "medium",
            "title": "No BGP Update-Activity Telemetry Buckets Returned",
            "detail": f"Resource {resource} returned 0 RIPE RIS update-activity buckets.",
            "remediation": "Verify prefix/ASN visibility in global BGP routing tables and RIS collectors.",
        })
    if peak_churn > max_peak:
        findings.append({
            "id": "FLAP-02",
            "severity": "critical",
            "title": "Severe BGP Route-Flap Spike Exceeding Policy Threshold",
            "detail": f"Peak single-bucket churn for {resource} reached {peak_churn} updates (threshold {max_peak}).",
            "remediation": "Inspect eBGP BFD timers, physical WAN optics, and upstream transit session resets.",
        })
    if total_wdr > max_wdr:
        findings.append({
            "id": "FLAP-03",
            "severity": "high",
            "title": "Elevated BGP Withdrawal Volume (Transit Instability or Blackhole)",
            "detail": f"Observed {total_wdr} BGP withdrawals for {resource} (threshold {max_wdr}).",
            "remediation": "Audit upstream BGP hold-timers, graceful-restart, and RTBH/DDoS scrubbing triggers.",
        })
    if withdrawal_heavy_buckets > 0:
        findings.append({
            "id": "FLAP-04",
            "severity": "high",
            "title": "Withdrawal-Dominated Buckets Detected (Potential Outage or Hijack Oscillation)",
            "detail": f"{withdrawal_heavy_buckets} sampling bucket(s) had withdrawals exceeding announcements (>=25).",
            "remediation": "Correlate withdrawal windows with perimeter firewall/router syslog and RPKI ROA state.",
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
        "sample_buckets": len(updates),
        "total_announcements": total_ann,
        "total_withdrawals": total_wdr,
        "peak_bucket_churn": peak_churn,
        "live_queried": live_queried,
        "live_error": live_error,
        "status": status,
        "findings": findings,
    }


@router.get("/network/ripe-bgp-update-activity-flap", response_class=HTMLResponse)
async def ripe_bgp_flap_page(request: Request) -> HTMLResponse:
    sample = audit_ripe_bgp_update_activity()
    esc_title = html.escape(PAGE_TITLE)
    rows = "".join(
        f"<tr><th scope=\"row\">{html.escape(f['id'])}</th>"
        f"<td>{html.escape(f['title'])}</td>"
        f"<td>{html.escape(f['severity'])}</td>"
        f"<td>{html.escape(f['remediation'])}</td></tr>"
        for f in sample["findings"]
    ) or "<tr><th scope=\"row\">PASS</th><td>BGP update-activity stability within policy</td><td>info</td><td>None</td></tr>"
    body = (
        f"<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{esc_title}</title></head><body>"
        f"<h1>{esc_title}</h1>"
        f"<p>Standards: {html.escape(STANDARDS)}</p>"
        f"<p>Sample Resource: <code>{html.escape(sample['resource'])}</code> | "
        f"Peak Churn: <strong>{sample['peak_bucket_churn']}</strong> | "
        f"Withdrawals: <strong>{sample['total_withdrawals']}</strong> | "
        f"Status: <strong>{html.escape(sample['status'])}</strong></p>"
        f"<table><thead><tr><th scope=\"col\">ID</th><th scope=\"col\">Check</th>"
        f"<th scope=\"col\">Severity</th><th scope=\"col\">Remediation</th></tr></thead>"
        f"<tbody>{rows}</tbody></table>"
        f"<p><a href=\"/network/ripe-bgp-update-activity-flap/export.md\">Export Markdown</a></p>"
        f"</body></html>"
    )
    return HTMLResponse(body)


@router.get("/network/ripe-bgp-update-activity-flap/export.md", response_class=PlainTextResponse)
async def ripe_bgp_flap_md() -> PlainTextResponse:
    sample = audit_ripe_bgp_update_activity()
    lines = [
        f"# {PAGE_TITLE}",
        "",
        f"Standards: {STANDARDS}",
        "",
        f"- Resource: `{sample['resource']}`",
        f"- Sample Buckets: `{sample['sample_buckets']}`",
        f"- Total Announcements: `{sample['total_announcements']}`",
        f"- Total Withdrawals: `{sample['total_withdrawals']}`",
        f"- Peak Bucket Churn: `{sample['peak_bucket_churn']}`",
        f"- Status: `{sample['status']}`",
    ]
    return PlainTextResponse("\n".join(lines) + "\n")


@router.post("/api/v1/network/ripe-bgp-update-activity-flap/audit")
async def ripe_bgp_flap_audit_api(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    return JSONResponse(audit_ripe_bgp_update_activity(payload if isinstance(payload, dict) else {}))


def register(app, T=None):
    app.include_router(router)

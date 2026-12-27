"""Firewall Enterprise Auditor FWV214A: Live Zero-Key PeeringDB Organization Entity."""
from __future__ import annotations

import http.client
import json
import time
from typing import Any
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

COLS = [
    ("org_id", "PeeringDB organization identifier", "int"),
    ("org_name", "Registered PeeringDB organization name", "text"),
    ("status", "PeeringDB record status", "text"),
    ("country", "ISO-3166 country code", "text"),
    ("city", "Organization headquarters city", "text"),
    ("https_website", "Organization website uses HTTPS", "bool"),
    ("source_mode", "Live API or offline payload", "text"),
    ("score", "Posture score 0-100", "int"),
    ("grade", "Posture grade A-F", "text"),
    ("findings", "Audit findings", "list"),
]


def fetch_peeringdb_org(org_id: int = 4715, timeout: int = 10) -> dict[str, Any]:
    """Fetch PeeringDB organization entity over HTTPS (zero-key, bounded)."""
    if not isinstance(org_id, int) or org_id < 1 or org_id > 10_000_000:
        raise ValueError("org_id must be a positive integer")
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("www.peeringdb.com", timeout=timeout)
    try:
        conn.request(
            "GET",
            f"/api/org?id={org_id}",
            headers={"User-Agent": "MMIT-FW-Auditor/1.0", "Accept": "application/json"},
        )
        resp = conn.getresponse()
        raw = resp.read(131072)
        status_code = resp.status
    finally:
        conn.close()
    elapsed = round(time.monotonic() - t0, 3)
    if status_code != 200:
        return {"ok": False, "http_status": status_code, "elapsed_s": elapsed, "org": {}}
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    rows = parsed.get("data") or []
    org = rows[0] if rows else {}
    return {"ok": bool(org), "http_status": status_code, "elapsed_s": elapsed, "org": org}


def audit_peeringdb_org(payload: dict[str, Any]) -> dict[str, Any]:
    """Evaluate PeeringDB organization trust & contact posture for BGP peer validation."""
    org_id = int(payload.get("org_id", 4715))
    live = bool(payload.get("live", False))
    org_data = payload.get("org") if isinstance(payload.get("org"), dict) else None
    source_mode = "offline"
    elapsed_s = 0.0
    http_status = 200

    if org_data is None and live:
        fetched = fetch_peeringdb_org(org_id=org_id, timeout=int(payload.get("timeout", 10)))
        source_mode = "live"
        elapsed_s = fetched.get("elapsed_s", 0.0)
        http_status = fetched.get("http_status", 0)
        org_data = fetched.get("org") or {}
    elif org_data is None:
        org_data = {
            "id": org_id,
            "name": "Example Transit Corp",
            "status": "ok",
            "country": "US",
            "city": "Ashburn",
            "website": "https://example.org/",
            "address1": "100 Example Way",
        }

    findings: list[dict[str, Any]] = []
    score = 100

    org_name = str(org_data.get("name") or "").strip()
    status = str(org_data.get("status") or "").strip().lower()
    country = str(org_data.get("country") or "").strip().upper()
    city = str(org_data.get("city") or "").strip()
    website = str(org_data.get("website") or "").strip()
    https_website = website.lower().startswith("https://")

    if not org_name:
        score -= 35
        findings.append({"id": "FWV214A-01", "severity": "high", "title": "Missing PeeringDB organization name", "remediation": "Verify peer org_id in PeeringDB before provisioning BGP peering filters."})
    if status != "ok":
        score -= 30
        findings.append({"id": "FWV214A-02", "severity": "high", "title": f"PeeringDB organization status is '{status or 'unknown'}' (expected 'ok')", "remediation": "Hold automated prefix-list acceptance until peer PeeringDB record returns to active 'ok' status."})
    if len(country) != 2:
        score -= 15
        findings.append({"id": "FWV214A-03", "severity": "medium", "title": "Missing or invalid ISO-3166 country code on PeeringDB organization", "remediation": "Validate peer jurisdiction and sanctions/geofence policy before enabling eBGP sessions."})
    if not city:
        score -= 10
        findings.append({"id": "FWV214A-04", "severity": "low", "title": "Missing headquarters city on PeeringDB organization record", "remediation": "Record peer NOC geography in peering CMDB."})
    if not https_website:
        score -= 15
        findings.append({"id": "FWV214A-05", "severity": "medium", "title": "PeeringDB organization website missing or not HTTPS", "remediation": "Require HTTPS-verified peering policy page before trusting automated IRR/RPKI contacts."})

    score = max(0, min(100, score))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "schema": "mmit.fw.peeringdb_org_entity.v1",
        "org_id": int(org_data.get("id") or org_id),
        "org_name": org_name,
        "status": status or "unknown",
        "country": country,
        "city": city,
        "website": website,
        "https_website": https_website,
        "source_mode": source_mode,
        "http_status": http_status,
        "elapsed_s": elapsed_s,
        "score": score,
        "grade": grade,
        "finding_count": len(findings),
        "findings": findings,
    }


@router.post("/api/v1/network/fw-peeringdb-org-entity/audit")
async def api_audit_peeringdb_org(request: Request):
    from . import apiq
    tok = apiq.authenticate(request, "compliance:read")
    apiq.allowed_orgs(tok)
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    return JSONResponse(audit_peeringdb_org(payload))


@router.get("/network/fw-peeringdb-org-entity/report.md")
async def md_peeringdb_org_report():
    res = audit_peeringdb_org({})
    lines = [
        "# PeeringDB Organization Entity FW Audit (FWV214A)",
        f"- Organization: {res['org_name']} (ID {res['org_id']})",
        f"- Status: {res['status']} | Country: {res['country']} | City: {res['city']}",
        f"- Score: {res['score']}/100 (Grade {res['grade']})",
    ]
    return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")


def register(app, T=None):
    app.include_router(router)

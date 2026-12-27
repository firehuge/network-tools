"""Live Zero-Key RIPE Stat Geoloc Prefix-Jurisdiction & Geo-Fence FW Auditor (FWV203A)."""
from __future__ import annotations

import http.client
import ipaddress
import json
import sqlite3
import time
import urllib.parse
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, PlainTextResponse

router = APIRouter()

_RIPE_STAT_HOST = "stat.ripe.net"
_MAX_GEO_BYTES = 262144
_DEFAULT_PREFIX = "193.0.0.0/21"

TABLE = "fw_enterprise_ripe_geoloc_sovereignty_fw_auditor"

COLS = [
    ("id", "Unique audit row identifier", "int"),
    ("org_id", "Organization scope identifier", "int"),
    ("target_prefix", "Audited IPv4/IPv6 CIDR prefix", "text"),
    ("countries_csv", "Comma-separated ISO country codes reported by RIPE Geoloc", "text"),
    ("located_resource_count", "Number of geolocated resource blocks", "int"),
    ("max_covered_pct", "Maximum covered percentage across locations", "num"),
    ("risk_score", "Computed risk score (0-100)", "int"),
    ("posture_grade", "Compliance posture verdict", "text"),
    ("findings_json", "JSON array of findings", "text"),
    ("created_at", "UTC timestamp of audit", "datetime"),
]


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {TABLE} (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            org_id INTEGER NOT NULL DEFAULT 1,
            target_prefix TEXT NOT NULL DEFAULT '',
            countries_csv TEXT NOT NULL DEFAULT '',
            located_resource_count INTEGER NOT NULL DEFAULT 0,
            max_covered_pct REAL NOT NULL DEFAULT 0.0,
            risk_score INTEGER NOT NULL DEFAULT 0,
            posture_grade TEXT NOT NULL DEFAULT 'pass',
            findings_json TEXT NOT NULL DEFAULT '[]',
            created_at TEXT NOT NULL DEFAULT (datetime('now'))
        )
        """
    )


def _normalize_prefix(raw: str) -> str:
    cleaned = (raw or _DEFAULT_PREFIX).strip()
    if "/" in cleaned:
        return str(ipaddress.ip_network(cleaned, strict=False))
    return str(ipaddress.ip_address(cleaned))


def fetch_ripe_geoloc(prefix: str = _DEFAULT_PREFIX, timeout: int = 10) -> Dict[str, Any]:
    """Fetch live RIPE Stat geoloc jurisdiction metadata (zero-key, SSRF-locked, bounded)."""
    norm = _normalize_prefix(prefix)
    qs = urllib.parse.urlencode({"resource": norm})
    path = f"/data/geoloc/data.json?{qs}"
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection(_RIPE_STAT_HOST, timeout=timeout)
    try:
        conn.request("GET", path, headers={"User-Agent": "MMIT-RIPE-Geoloc/1.0"})
        resp = conn.getresponse()
        raw = resp.read(_MAX_GEO_BYTES)
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        if resp.status != 200:
            return {
                "ok": False,
                "status_code": resp.status,
                "elapsed_ms": elapsed_ms,
                "target_prefix": norm,
                "error": f"HTTP {resp.status}",
            }
        data = json.loads(raw.decode("utf-8", errors="replace"))
    finally:
        conn.close()

    located = (data.get("data") or {}).get("located_resources") or []
    countries: List[str] = []
    max_pct = 0.0
    for block in located:
        for loc in block.get("locations") or []:
            cc = str(loc.get("country") or "").strip().upper()
            if cc and cc not in countries:
                countries.append(cc)
            pct = float(loc.get("covered_percentage") or 0.0)
            if pct > max_pct:
                max_pct = pct
    return {
        "ok": True,
        "status_code": 200,
        "elapsed_ms": elapsed_ms,
        "target_prefix": norm,
        "countries": countries,
        "located_resource_count": len(located),
        "max_covered_pct": round(max_pct, 2),
    }


def evaluate_geoloc_sovereignty(
    record: Dict[str, Any], allowed_countries: List[str] | None = None
) -> Dict[str, Any]:
    """Score prefix jurisdiction compliance against firewall geo-fence allow-lists."""
    findings: List[Dict[str, str]] = []
    risk = 0
    countries = [str(c).upper() for c in (record.get("countries") or [])]
    if not record.get("ok"):
        findings.append(
            {
                "code": "ripe_geoloc_lookup_failed",
                "severity": "high",
                "detail": str(record.get("error") or "RIPE Stat geoloc query failed"),
            }
        )
        risk += 50
    else:
        if not countries:
            findings.append(
                {
                    "code": "geoloc_country_unknown",
                    "severity": "medium",
                    "detail": "No geolocation country returned for prefix",
                }
            )
            risk += 30
        if allowed_countries:
            allow_set = {str(c).upper() for c in allowed_countries}
            disallowed = [c for c in countries if c not in allow_set]
            if disallowed:
                findings.append(
                    {
                        "code": "geoloc_country_outside_geofence",
                        "severity": "high",
                        "detail": f"Prefix resolves outside allowed geo-fence: {disallowed}",
                    }
                )
                risk += 45
    risk = min(100, risk)
    grade = "pass" if risk < 20 else ("warn" if risk < 50 else "fail")
    return {
        "schema": "mmit.fw.ripe_geoloc_sovereignty.v1",
        "target_prefix": record.get("target_prefix", _DEFAULT_PREFIX),
        "countries": countries,
        "located_resource_count": int(record.get("located_resource_count", 0)),
        "max_covered_pct": float(record.get("max_covered_pct", 0.0)),
        "risk_score": risk,
        "posture_grade": grade,
        "findings": findings,
    }


@router.post("/api/v1/network/fw-ripe-geoloc-sovereignty/audit")
async def api_ripe_geoloc_audit(request: Request) -> JSONResponse:
    from . import apiq

    tok = apiq.authenticate(request, "compliance:read")
    orgs = apiq.allowed_orgs(tok)
    org_id = int(orgs[0]) if orgs else 1
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    prefix = str(payload.get("target_prefix") or _DEFAULT_PREFIX)
    allowed = payload.get("allowed_countries") if isinstance(payload.get("allowed_countries"), list) else None
    live = bool(payload.get("live", False))
    if live:
        rec = fetch_ripe_geoloc(prefix)
    else:
        rec = {
            "ok": True,
            "target_prefix": _normalize_prefix(prefix),
            "countries": payload.get("countries") if isinstance(payload.get("countries"), list) else ["NL"],
            "located_resource_count": int(payload.get("located_resource_count", 1)),
            "max_covered_pct": float(payload.get("max_covered_pct", 100.0)),
        }
    result = evaluate_geoloc_sovereignty(rec, allowed_countries=allowed)
    result["org_id"] = org_id
    return JSONResponse(result)


@router.get("/network/fw-ripe-geoloc-sovereignty/report.md")
async def md_ripe_geoloc_report() -> PlainTextResponse:
    lines = [
        "# RIPE Stat Geoloc Prefix-Jurisdiction & Geo-Fence Firewall Audit",
        "",
        "- Endpoint: `https://stat.ripe.net/data/geoloc/data.json` (zero-key, SSRF-locked)",
        "- Checks: prefix geolocation coverage, country-code allow-list geo-fencing",
    ]
    return PlainTextResponse("\n".join(lines), media_type="text/markdown")


def register(app: Any, T: Any = None) -> None:
    app.include_router(router)

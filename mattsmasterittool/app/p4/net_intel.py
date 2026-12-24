"""Enterprise BGP RPKI & Multi-Cloud Egress Prefix Intelligence.

Offline-first SQLite cache with opt-in live sync against 4 zero-key official
network intelligence feeds:
  - RIPEstat RPKI ROA Validation (`https://stat.ripe.net/data/rpki-validation/data.json`)
  - AWS Official IP Ranges (`https://ip-ranges.amazonaws.com/ip-ranges.json`)
  - Google Cloud Official IP Ranges (`https://www.gstatic.com/ipranges/cloud.json`)
  - Cloudflare Official Edge IP Ranges (`https://api.cloudflare.com/client/v4/ips`)

All outbound calls use strict static HTTPS allow-listed URLs (no user-supplied
hostnames), bounded timeouts, and never run unless explicitly requested.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.parse
import urllib.request
from typing import Any, Optional

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse

from ..db import conn, now
from ..main import render, require, user
from . import apiq
from .apiq import ApiError

router = APIRouter()

SCHEMA = """
CREATE TABLE IF NOT EXISTS net_intel_cloud_prefixes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    cidr TEXT NOT NULL,
    ip_version INTEGER NOT NULL DEFAULT 4,
    service TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    sync_token TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(provider, cidr, service, region)
);
CREATE INDEX IF NOT EXISTS idx_net_intel_cloud_prov ON net_intel_cloud_prefixes(provider, ip_version);

CREATE TABLE IF NOT EXISTS net_intel_rpki_cache (
    asn INTEGER NOT NULL,
    prefix TEXT NOT NULL,
    status TEXT NOT NULL,
    validating_roas_json TEXT NOT NULL DEFAULT '[]',
    checked_at TEXT NOT NULL,
    PRIMARY KEY (asn, prefix)
);

CREATE TABLE IF NOT EXISTS net_intel_rdap_cache (
    ip TEXT PRIMARY KEY,
    handle TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    cidrs_json TEXT NOT NULL DEFAULT '[]',
    org_name TEXT NOT NULL DEFAULT '',
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_asn_cache (
    asn INTEGER PRIMARY KEY,
    holder TEXT NOT NULL DEFAULT '',
    announced INTEGER NOT NULL DEFAULT 0,
    prefix_count INTEGER NOT NULL DEFAULT 0,
    sample_prefixes_json TEXT NOT NULL DEFAULT '[]',
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_ipinfo_cache (
    ip TEXT PRIMARY KEY,
    org TEXT NOT NULL DEFAULT '',
    city TEXT NOT NULL DEFAULT '',
    region TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '',
    timezone TEXT NOT NULL DEFAULT '',
    anycast INTEGER NOT NULL DEFAULT 0,
    checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS net_intel_peeringdb_cache (
    asn INTEGER PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    aka TEXT NOT NULL DEFAULT '',
    website TEXT NOT NULL DEFAULT '',
    info_type TEXT NOT NULL DEFAULT '',
    info_traffic TEXT NOT NULL DEFAULT '',
    policy_general TEXT NOT NULL DEFAULT '',
    ix_count INTEGER NOT NULL DEFAULT 0,
    fac_count INTEGER NOT NULL DEFAULT 0,
    checked_at TEXT NOT NULL
);
"""

PROVIDERS: dict[str, dict[str, str]] = {
    "aws": {
        "label": "Amazon Web Services (AWS)",
        "url": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    },
    "cloudflare": {
        "label": "Cloudflare Edge",
        "url": "https://api.cloudflare.com/client/v4/ips",
    },
    "gcp": {
        "label": "Google Cloud (GCP)",
        "url": "https://www.gstatic.com/ipranges/cloud.json",
    },
}

_RIPESTAT_RPKI_BASE = "https://stat.ripe.net/data/rpki-validation/data.json"
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)

COLS_RPKI = (
    ("asn", "Autonomous System Number", "int"),
    ("prefix", "CIDR prefix checked", "text"),
    ("status", "RPKI ROA validation status (valid, invalid, unknown)", "text"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of validation", "text"),
)

COLS_CLOUD_MATCH = (
    ("query", "Input IP address or CIDR prefix", "text"),
    ("matched", "Whether input falls inside at least one cached cloud prefix", "bool"),
    ("match_count", "Number of matching cloud prefix records", "int"),
)


def _fetch_json(url: str, timeout: int = 10) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in (
        "stat.ripe.net",
        "ip-ranges.amazonaws.com",
        "www.gstatic.com",
        "api.cloudflare.com",
        "rdap.org",
        "rdap.arin.net",
        "rdap.db.ripe.net",
        "rdap.apnic.net",
        "rdap.lacnic.net",
        "rdap.afrinic.net",
        "ipinfo.io",
        "api.ipinfo.io",
        "www.peeringdb.com",
    ):
        raise ValueError("URL host not in static HTTPS allow-list")
    req = urllib.request.Request(url, headers={"User-Agent": "MMIT-NetIntel/0.69", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # strict static HTTPS host allow-list above
        raw = resp.read(25 * 1024 * 1024)
    return json.loads(raw.decode("utf-8"))


def parse_asn(val: Any) -> int:
    m = _ASN_RE.match(str(val or "").strip())
    if not m:
        raise ValueError("Invalid ASN (expected integer or AS<number>)")
    asn = int(m.group(1))
    if asn < 1 or asn > 4294967295:
        raise ValueError("ASN out of valid 32-bit range")
    return asn


def parse_prefix(val: str) -> str:
    net = ipaddress.ip_network(str(val or "").strip(), strict=False)
    return str(net)


def parse_cloud_feed(provider: str, payload: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    p = provider.strip().lower()
    rows: list[dict[str, Any]] = []
    if p == "aws":
        tok = str(payload.get("syncToken") or payload.get("createDate") or "")
        for item in payload.get("prefixes") or []:
            cidr = item.get("ip_prefix")
            if cidr:
                rows.append({"cidr": cidr, "ip_version": 4, "service": str(item.get("service") or ""), "region": str(item.get("region") or "")})
        for item in payload.get("ipv6_prefixes") or []:
            cidr = item.get("ipv6_prefix")
            if cidr:
                rows.append({"cidr": cidr, "ip_version": 6, "service": str(item.get("service") or ""), "region": str(item.get("region") or "")})
        return tok, rows
    if p == "gcp":
        tok = str(payload.get("syncToken") or payload.get("creationTime") or "")
        for item in payload.get("prefixes") or []:
            if item.get("ipv4Prefix"):
                rows.append({"cidr": item["ipv4Prefix"], "ip_version": 4, "service": str(item.get("service") or "Google Cloud"), "region": str(item.get("scope") or "")})
            elif item.get("ipv6Prefix"):
                rows.append({"cidr": item["ipv6Prefix"], "ip_version": 6, "service": str(item.get("service") or "Google Cloud"), "region": str(item.get("scope") or "")})
        return tok, rows
    if p == "cloudflare":
        res = payload.get("result") or {}
        tok = str(res.get("etag") or "")
        for cidr in res.get("ipv4_cidrs") or []:
            rows.append({"cidr": cidr, "ip_version": 4, "service": "Cloudflare Edge", "region": "global"})
        for cidr in res.get("ipv6_cidrs") or []:
            rows.append({"cidr": cidr, "ip_version": 6, "service": "Cloudflare Edge", "region": "global"})
        return tok, rows
    raise ValueError(f"Unsupported cloud provider '{provider}'")


def store_cloud_prefixes(provider: str, sync_token: str, rows: list[dict[str, Any]]) -> int:
    p = provider.strip().lower()
    ts = now()
    with conn() as c:
        c.execute("DELETE FROM net_intel_cloud_prefixes WHERE provider=?", (p,))
        c.executemany(
            "INSERT OR IGNORE INTO net_intel_cloud_prefixes(provider, cidr, ip_version, service, region, sync_token, updated_at) VALUES(?,?,?,?,?,?,?)",
            [(p, r["cidr"], int(r["ip_version"]), r.get("service", ""), r.get("region", ""), sync_token, ts) for r in rows],
        )
    return len(rows)


def sync_cloud_prefixes(provider: str, *, fetcher=_fetch_json) -> dict[str, Any]:
    p = provider.strip().lower()
    if p not in PROVIDERS:
        raise ValueError(f"Unsupported provider '{provider}'; choose one of: {', '.join(sorted(PROVIDERS))}")
    payload = fetcher(PROVIDERS[p]["url"])
    tok, rows = parse_cloud_feed(p, payload)
    count = store_cloud_prefixes(p, tok, rows)
    return {"provider": p, "label": PROVIDERS[p]["label"], "sync_token": tok, "prefix_count": count}


def match_ip_against_cloud_prefixes(query: str, provider: str = "") -> dict[str, Any]:
    raw = str(query or "").strip()
    target = ipaddress.ip_network(raw, strict=False)
    ver = target.version
    p_clean = provider.strip().lower()
    sql = "SELECT provider, cidr, service, region, sync_token, updated_at FROM net_intel_cloud_prefixes WHERE ip_version=?"
    params: list[Any] = [ver]
    if p_clean:
        if p_clean not in PROVIDERS:
            raise ValueError(f"Unsupported provider '{provider}'")
        sql += " AND provider=?"
        params.append(p_clean)
    matches: list[dict[str, Any]] = []
    with conn() as c:
        for row in c.execute(sql, params).fetchall():
            try:
                net = ipaddress.ip_network(row["cidr"], strict=False)
            except ValueError:
                continue
            if target.subnet_of(net):
                matches.append({
                    "provider": row["provider"],
                    "cidr": row["cidr"],
                    "service": row["service"],
                    "region": row["region"],
                    "sync_token": row["sync_token"],
                    "updated_at": row["updated_at"],
                })
    return {"query": str(target), "matched": bool(matches), "match_count": len(matches), "matches": matches}


def check_rpki(asn_raw: Any, prefix_raw: str, *, live: bool = False, fetcher=_fetch_json) -> dict[str, Any]:
    asn = parse_asn(asn_raw)
    prefix = parse_prefix(prefix_raw)
    with conn() as c:
        cached = c.execute(
            "SELECT asn, prefix, status, validating_roas_json, checked_at FROM net_intel_rpki_cache WHERE asn=? AND prefix=?",
            (asn, prefix),
        ).fetchone()
    if cached and not live:
        return {
            "asn": int(cached["asn"]),
            "prefix": cached["prefix"],
            "status": cached["status"],
            "validating_roas": json.loads(cached["validating_roas_json"] or "[]"),
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {
            "asn": asn,
            "prefix": prefix,
            "status": "unknown",
            "validating_roas": [],
            "cached": False,
            "checked_at": "",
        }
    q = urllib.parse.urlencode({"resource": str(asn), "prefix": prefix})
    payload = fetcher(f"{_RIPESTAT_RPKI_BASE}?{q}")
    data = payload.get("data") or {}
    status = str(data.get("status") or "unknown").lower()
    roas = data.get("validating_roas") or []
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_rpki_cache(asn, prefix, status, validating_roas_json, checked_at) VALUES(?,?,?,?,?)",
            (asn, prefix, status, json.dumps(roas), ts),
        )
    return {
        "asn": asn,
        "prefix": prefix,
        "status": status,
        "validating_roas": roas,
        "cached": False,
        "checked_at": ts,
    }


@router.get("/api/v1/network/intel/rpki")
def api_network_intel_rpki(request: Request, asn: str = "", prefix: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = check_rpki(asn, prefix, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"RIPEstat RPKI lookup failed: {exc}")
    return JSONResponse(res)


@router.get("/api/v1/network/intel/cloud-match")
def api_network_intel_cloud_match(request: Request, ip: str = "", provider: str = "", sync: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    sync_summary: list[dict[str, Any]] = []
    try:
        if sync:
            targets = [provider.strip().lower()] if provider.strip() else sorted(PROVIDERS.keys())
            for p in targets:
                sync_summary.append(sync_cloud_prefixes(p))
        res = match_ip_against_cloud_prefixes(ip, provider=provider)
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"Cloud prefix feed sync failed: {exc}")
    if sync_summary:
        res["synced"] = sync_summary
    return JSONResponse(res)


_RIPESTAT_ASN_OVERVIEW = "https://stat.ripe.net/data/as-overview/data.json"
_RIPESTAT_ASN_PREFIXES = "https://stat.ripe.net/data/announced-prefixes/data.json"
_RDAP_IP_BASE = "https://rdap.org/ip/"

COLS_RDAP = (
    ("ip", "Queried IP address", "text"),
    ("handle", "RIR network handle", "text"),
    ("name", "Registered network name", "text"),
    ("country", "Registered ISO country code", "text"),
    ("org_name", "Registered organization or entity name", "text"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of lookup", "text"),
)

COLS_ASN = (
    ("asn", "Autonomous System Number", "int"),
    ("holder", "Registered AS holder / organization", "text"),
    ("announced", "Whether the AS is currently announced in global BGP", "bool"),
    ("prefix_count", "Total announced BGP prefixes", "int"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of lookup", "text"),
)


def _extract_rdap_org(payload: dict[str, Any]) -> str:
    for ent in payload.get("entities") or []:
        vcard = ent.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) >= 2 and isinstance(vcard[1], list):
            for row in vcard[1]:
                if isinstance(row, list) and len(row) >= 4 and row[0] == "fn" and row[3]:
                    return str(row[3]).strip()
    return str(payload.get("name") or "").strip()


def lookup_rdap_ip(ip_raw: str, *, live: bool = False, fetcher=_fetch_json) -> dict[str, Any]:
    ip_str = str(ipaddress.ip_address(str(ip_raw or "").strip()))
    with conn() as c:
        cached = c.execute(
            "SELECT ip, handle, name, country, cidrs_json, org_name, checked_at FROM net_intel_rdap_cache WHERE ip=?",
            (ip_str,),
        ).fetchone()
    if cached and not live:
        return {
            "ip": cached["ip"],
            "handle": cached["handle"],
            "name": cached["name"],
            "country": cached["country"],
            "cidrs": json.loads(cached["cidrs_json"] or "[]"),
            "org_name": cached["org_name"],
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {"ip": ip_str, "handle": "", "name": "", "country": "", "cidrs": [], "org_name": "", "cached": False, "checked_at": ""}

    payload = fetcher(f"{_RDAP_IP_BASE}{urllib.parse.quote(ip_str, safe=':')}")
    cidrs: list[str] = []
    for c_item in payload.get("cidr0_cidrs") or []:
        if c_item.get("v4prefix") and c_item.get("length") is not None:
            cidrs.append(f"{c_item['v4prefix']}/{c_item['length']}")
        elif c_item.get("v6prefix") and c_item.get("length") is not None:
            cidrs.append(f"{c_item['v6prefix']}/{c_item['length']}")
    handle = str(payload.get("handle") or "")
    name = str(payload.get("name") or "")
    country = str(payload.get("country") or "")
    org_name = _extract_rdap_org(payload)
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_rdap_cache(ip, handle, name, country, cidrs_json, org_name, checked_at) VALUES(?,?,?,?,?,?,?)",
            (ip_str, handle, name, country, json.dumps(cidrs), org_name, ts),
        )
    return {
        "ip": ip_str,
        "handle": handle,
        "name": name,
        "country": country,
        "cidrs": cidrs,
        "org_name": org_name,
        "cached": False,
        "checked_at": ts,
    }


def lookup_asn_overview(asn_raw: Any, *, live: bool = False, fetcher=_fetch_json) -> dict[str, Any]:
    asn = parse_asn(asn_raw)
    with conn() as c:
        cached = c.execute(
            "SELECT asn, holder, announced, prefix_count, sample_prefixes_json, checked_at FROM net_intel_asn_cache WHERE asn=?",
            (asn,),
        ).fetchone()
    if cached and not live:
        return {
            "asn": int(cached["asn"]),
            "holder": cached["holder"],
            "announced": bool(cached["announced"]),
            "prefix_count": int(cached["prefix_count"]),
            "sample_prefixes": json.loads(cached["sample_prefixes_json"] or "[]"),
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {"asn": asn, "holder": "", "announced": False, "prefix_count": 0, "sample_prefixes": [], "cached": False, "checked_at": ""}

    q = urllib.parse.urlencode({"resource": f"AS{asn}"})
    ov = (fetcher(f"{_RIPESTAT_ASN_OVERVIEW}?{q}").get("data") or {})
    pf = (fetcher(f"{_RIPESTAT_ASN_PREFIXES}?{q}").get("data") or {})
    prefixes = [str(x.get("prefix")) for x in (pf.get("prefixes") or []) if x.get("prefix")]
    holder = str(ov.get("holder") or "")
    announced = bool(ov.get("announced"))
    sample = prefixes[:25]
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_asn_cache(asn, holder, announced, prefix_count, sample_prefixes_json, checked_at) VALUES(?,?,?,?,?,?)",
            (asn, holder, 1 if announced else 0, len(prefixes), json.dumps(sample), ts),
        )
    return {
        "asn": asn,
        "holder": holder,
        "announced": announced,
        "prefix_count": len(prefixes),
        "sample_prefixes": sample,
        "cached": False,
        "checked_at": ts,
    }


@router.get("/api/v1/network/intel/rdap")
def api_network_intel_rdap(request: Request, ip: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = lookup_rdap_ip(ip, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"RDAP IP lookup failed: {exc}")
    return JSONResponse(res)


@router.get("/api/v1/network/intel/asn")
def api_network_intel_asn(request: Request, asn: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = lookup_asn_overview(asn, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"RIPEstat ASN lookup failed: {exc}")
    return JSONResponse(res)


COLS_IPINFO = (
    ("ip", "Queried IP address", "text"),
    ("org", "ASN and organization string", "text"),
    ("city", "City name", "text"),
    ("region", "State or region", "text"),
    ("country", "ISO country code", "text"),
    ("timezone", "IANA timezone", "text"),
    ("anycast", "Whether IP is anycast", "bool"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of lookup", "text"),
)


def lookup_ipinfo(ip_raw: str, *, live: bool = False, token: str = "", fetcher=_fetch_json) -> dict[str, Any]:
    ip_str = str(ipaddress.ip_address(str(ip_raw or "").strip()))
    with conn() as c:
        cached = c.execute(
            "SELECT ip, org, city, region, country, timezone, anycast, checked_at FROM net_intel_ipinfo_cache WHERE ip=?",
            (ip_str,),
        ).fetchone()
    if cached and not live:
        return {
            "ip": cached["ip"],
            "org": cached["org"],
            "city": cached["city"],
            "region": cached["region"],
            "country": cached["country"],
            "timezone": cached["timezone"],
            "anycast": bool(cached["anycast"]),
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {"ip": ip_str, "org": "", "city": "", "region": "", "country": "", "timezone": "", "anycast": False, "cached": False, "checked_at": ""}

    tok = (token or os.environ.get("IPINFO_API_TOKEN") or "").strip()
    qs = f"?{urllib.parse.urlencode({'token': tok})}" if tok else ""
    payload = fetcher(f"https://ipinfo.io/{urllib.parse.quote(ip_str, safe=':')}/json{qs}")
    org = str(payload.get("org") or "")
    city = str(payload.get("city") or "")
    region = str(payload.get("region") or "")
    country = str(payload.get("country") or "")
    tz = str(payload.get("timezone") or "")
    anycast = bool(payload.get("anycast"))
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_ipinfo_cache(ip, org, city, region, country, timezone, anycast, checked_at) VALUES(?,?,?,?,?,?,?,?)",
            (ip_str, org, city, region, country, tz, 1 if anycast else 0, ts),
        )
    return {
        "ip": ip_str,
        "org": org,
        "city": city,
        "region": region,
        "country": country,
        "timezone": tz,
        "anycast": anycast,
        "cached": False,
        "checked_at": ts,
    }


@router.get("/api/v1/network/intel/ipinfo")
def api_network_intel_ipinfo(request: Request, ip: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = lookup_ipinfo(ip, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"IPinfo lookup failed: {exc}")
    return JSONResponse(res)


COLS_PEERINGDB = (
    ("asn", "Autonomous System Number", "int"),
    ("name", "Network organization name in PeeringDB", "text"),
    ("info_type", "Network type (Content, NSP, Enterprise, etc.)", "text"),
    ("info_traffic", "Self-reported traffic volume tier", "text"),
    ("policy_general", "Peering policy (Open, Selective, Restrictive)", "text"),
    ("ix_count", "Number of Internet Exchange Points present", "int"),
    ("fac_count", "Number of colocation facilities present", "int"),
    ("cached", "Whether result came from local SQLite cache", "bool"),
    ("checked_at", "UTC ISO timestamp of lookup", "text"),
)


def lookup_peeringdb_asn(asn_raw: Any, *, live: bool = False, fetcher=_fetch_json) -> dict[str, Any]:
    asn = parse_asn(asn_raw)
    with conn() as c:
        cached = c.execute(
            "SELECT asn, name, aka, website, info_type, info_traffic, policy_general, ix_count, fac_count, checked_at FROM net_intel_peeringdb_cache WHERE asn=?",
            (asn,),
        ).fetchone()
    if cached and not live:
        return {
            "asn": int(cached["asn"]),
            "name": cached["name"],
            "aka": cached["aka"],
            "website": cached["website"],
            "info_type": cached["info_type"],
            "info_traffic": cached["info_traffic"],
            "policy_general": cached["policy_general"],
            "ix_count": int(cached["ix_count"]),
            "fac_count": int(cached["fac_count"]),
            "cached": True,
            "checked_at": cached["checked_at"],
        }
    if not live:
        return {
            "asn": asn, "name": "", "aka": "", "website": "", "info_type": "",
            "info_traffic": "", "policy_general": "", "ix_count": 0, "fac_count": 0,
            "cached": False, "checked_at": "",
        }
    q = urllib.parse.urlencode({"asn": str(asn)})
    payload = fetcher(f"https://www.peeringdb.com/api/net?{q}")
    rows = payload.get("data") or []
    row = rows[0] if rows else {}
    name = str(row.get("name") or "")
    aka = str(row.get("aka") or "")
    website = str(row.get("website") or "")
    info_type = str(row.get("info_type") or "")
    info_traffic = str(row.get("info_traffic") or "")
    policy = str(row.get("policy_general") or "")
    ix_count = int(row.get("ix_count") or 0)
    fac_count = int(row.get("fac_count") or 0)
    ts = now()
    with conn() as c:
        c.execute(
            "INSERT OR REPLACE INTO net_intel_peeringdb_cache(asn, name, aka, website, info_type, info_traffic, policy_general, ix_count, fac_count, checked_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (asn, name, aka, website, info_type, info_traffic, policy, ix_count, fac_count, ts),
        )
    return {
        "asn": asn, "name": name, "aka": aka, "website": website, "info_type": info_type,
        "info_traffic": info_traffic, "policy_general": policy, "ix_count": ix_count,
        "fac_count": fac_count, "cached": False, "checked_at": ts,
    }


@router.get("/api/v1/network/intel/peeringdb")
def api_network_intel_peeringdb(request: Request, asn: str = "", live: bool = False):
    tok = apiq.authenticate(request, "compliance:read")
    if not apiq.allowed_orgs(tok):
        raise ApiError(403, "forbidden", "Token has no organization access")
    try:
        res = lookup_peeringdb_asn(asn, live=bool(live))
    except ValueError as exc:
        raise ApiError(400, "invalid_parameter", str(exc))
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"PeeringDB lookup failed: {exc}")
    return JSONResponse(res)


def _cache_stats() -> dict[str, int]:
    out = {"cloud_prefixes": 0, "rpki": 0, "rdap": 0, "asn": 0, "ipinfo": 0, "peeringdb": 0}
    try:
        with conn() as c:
            out["cloud_prefixes"] = c.execute("SELECT COUNT(*) FROM net_intel_cloud_prefixes").fetchone()[0]
            out["rpki"] = c.execute("SELECT COUNT(*) FROM net_intel_rpki_cache").fetchone()[0]
            out["rdap"] = c.execute("SELECT COUNT(*) FROM net_intel_rdap_cache").fetchone()[0]
            out["asn"] = c.execute("SELECT COUNT(*) FROM net_intel_asn_cache").fetchone()[0]
            out["ipinfo"] = c.execute("SELECT COUNT(*) FROM net_intel_ipinfo_cache").fetchone()[0]
            out["peeringdb"] = c.execute("SELECT COUNT(*) FROM net_intel_peeringdb_cache").fetchone()[0]
    except Exception:
        pass
    return out


@router.get("/network/intel", response_class=HTMLResponse)
def ui_network_intel(request: Request, u=Depends(user)):
    require(u, "Network", "ISSO", "Auditor", "Server")
    return render(
        request,
        "net_intel.html",
        u,
        stats=_cache_stats(),
        providers=sorted(PROVIDERS.items()),
        result=None,
        result_kind="",
        error="",
        form_action="cloud_match",
        form_ip="",
        form_asn="",
        form_prefix="",
        form_provider="",
        form_live=False,
    )


@router.post("/network/intel", response_class=HTMLResponse)
def ui_network_intel_post(
    request: Request,
    action: str = Form("cloud_match"),
    ip: str = Form(""),
    asn: str = Form(""),
    prefix: str = Form(""),
    provider: str = Form(""),
    live: str = Form(""),
    u=Depends(user),
):
    require(u, "Network", "ISSO", "Auditor", "Server")
    is_live = live.strip().lower() in ("1", "true", "on", "yes")
    result = None
    error = ""
    try:
        if action == "rpki":
            result = check_rpki(asn, prefix, live=is_live)
        elif action == "rdap":
            result = lookup_rdap_ip(ip, live=is_live)
        elif action == "asn":
            result = lookup_asn_overview(asn, live=is_live)
        elif action == "ipinfo":
            result = lookup_ipinfo(ip, live=is_live)
        elif action == "peeringdb":
            result = lookup_peeringdb_asn(asn, live=is_live)
        elif action == "sync_cloud":
            targets = [provider.strip().lower()] if provider.strip() else sorted(PROVIDERS.keys())
            result = {"synced": [sync_cloud_prefixes(p) for p in targets]}
        else:
            result = match_ip_against_cloud_prefixes(ip, provider=provider)
    except Exception as exc:
        error = str(exc)
    return render(
        request,
        "net_intel.html",
        u,
        stats=_cache_stats(),
        providers=sorted(PROVIDERS.items()),
        result=result,
        result_kind=action,
        error=error,
        form_action=action,
        form_ip=ip,
        form_asn=asn,
        form_prefix=prefix,
        form_provider=provider,
        form_live=is_live,
    )

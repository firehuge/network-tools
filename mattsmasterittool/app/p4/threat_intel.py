"""Opt-in Threat-Intelligence IP Reputation Enrichment (AbuseIPDB v2 & AlienVault OTX).

Off by default per provider. Only globally-routable public IPs are ever queried
externally (RFC 1918, loopback, link-local, CGNAT, and multicast addresses are
refused locally so internal infrastructure never leaks). Results are cached for
24 hours in SQLite to protect API quotas, and API keys are encrypted at rest.
"""
from __future__ import annotations

import ipaddress
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

import httpx
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import Response

from ..cloud import dec, enc
from ..db import ex, now, q
from ..main import T, audit, require, user
from ..main_p2 import go
from . import apiq
from .apiq import ApiError

router = APIRouter()
ALLOWED_ROLES = ("ISSO", "Network", "Server", "Auditor")
PROVIDERS = ("abuseipdb", "greynoise", "ipinfo", "otx", "rdap", "shodan_internetdb", "virustotal")
KEY_OPTIONAL_PROVIDERS = ("greynoise", "rdap", "shodan_internetdb")
RDAP_URL_TMPL = "https://rdap.arin.net/registry/ip/{ip}"
CACHE_TTL_HOURS = 24
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
OTX_URL_TMPL = "https://otx.alienvault.com/api/v1/indicators/{kind}/{ip}/general"
GREYNOISE_URL_TMPL = "https://api.greynoise.io/v3/community/{ip}"
IPINFO_URL_TMPL = "https://ipinfo.io/{ip}/json"
SHODAN_INTERNETDB_URL_TMPL = "https://internetdb.shodan.io/{ip}"
VIRUSTOTAL_URL_TMPL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"

COLS_THREAT_INTEL = [
    ("ip", "Queried public IPv4 or IPv6 address", "text"),
    ("provider", "Threat-intelligence provider (abuseipdb, greynoise, ipinfo, otx, rdap, shodan_internetdb, or virustotal)", "text"),
    ("risk_level", "Normalized risk verdict (clean, low, medium, high, critical)", "text"),
    ("confidence_score", "0-100 normalized reputation risk score", "int"),
    ("reports_or_pulses", "Total abuse reports (AbuseIPDB) or OTX pulse count", "int"),
    ("country_code", "ISO country code reported by provider", "text"),
    ("isp_or_asn", "ISP or ASN reported by provider", "text"),
    ("checked_at", "UTC timestamp when the IP was queried", "text"),
]

SCHEMA = """
CREATE TABLE IF NOT EXISTS threat_intel_providers(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 0,
    provider TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0,
    api_key_enc TEXT DEFAULT '',
    max_age_days INTEGER NOT NULL DEFAULT 90,
    updated_by TEXT DEFAULT '',
    updated_at TEXT NOT NULL,
    UNIQUE(org_id, provider)
);
CREATE TABLE IF NOT EXISTS threat_intel_cache(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 0,
    ip TEXT NOT NULL,
    provider TEXT NOT NULL,
    risk_level TEXT NOT NULL DEFAULT 'clean',
    confidence_score INTEGER NOT NULL DEFAULT 0,
    reports_or_pulses INTEGER NOT NULL DEFAULT 0,
    country_code TEXT DEFAULT '',
    isp_or_asn TEXT DEFAULT '',
    usage_type TEXT DEFAULT '',
    summary TEXT DEFAULT '',
    raw_json TEXT DEFAULT '{}',
    checked_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    UNIQUE(org_id, ip, provider)
);
CREATE INDEX IF NOT EXISTS idx_ti_cache_org_ip ON threat_intel_cache(org_id, ip, checked_at DESC);
"""


def _scope_org(u: dict) -> int:
    return int(u.get("org_id") or 0)


def validate_public_ip(ip_str: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    raw = (ip_str or "").strip()
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError as e:
        raise ValueError("Invalid IPv4 or IPv6 address") from e
    if not ip.is_global or ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        raise ValueError("Refused: only globally-routable public IP addresses may be queried externally")
    # Also refuse RFC 6598 shared/CGNAT space (first octet 100, second octet 64..127)
    if isinstance(ip, ipaddress.IPv4Address) and ip.packed[0] == 100 and 64 <= ip.packed[1] <= 127:
        raise ValueError("Refused: RFC 6598 CGNAT address cannot be queried externally")
    return ip


def _risk_from_score(score: int) -> str:
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    if score > 0:
        return "low"
    return "clean"


def _enc_key(raw: str) -> str:
    if not raw:
        return ""
    return enc({"k": raw})


def _dec_key(tok: str) -> str:
    if not tok:
        return ""
    try:
        d = dec(tok)
        return str((d or {}).get("k") or "")
    except Exception:
        return ""


def save_provider(
    *,
    org_id: int,
    provider: str,
    enabled: bool,
    api_key: str = "",
    max_age_days: int = 90,
    who: str = "system",
) -> dict[str, Any]:
    prov = (provider or "").strip().lower()
    if prov not in PROVIDERS:
        raise ValueError("Unsupported provider; choose abuseipdb, greynoise, otx, or shodan_internetdb")
    days = max(1, min(365, int(max_age_days or 90)))
    existing = q("SELECT * FROM threat_intel_providers WHERE org_id=? AND provider=?", (int(org_id), prov))
    key_enc = _enc_key(api_key.strip()) if api_key.strip() else (existing[0]["api_key_enc"] if existing else "")
    ts = now()
    if existing:
        ex(
            "UPDATE threat_intel_providers SET enabled=?, api_key_enc=?, max_age_days=?, updated_by=?, updated_at=? WHERE org_id=? AND provider=?",
            (1 if enabled else 0, key_enc, days, who, ts, int(org_id), prov),
        )
    else:
        ex(
            "INSERT INTO threat_intel_providers(org_id, provider, enabled, api_key_enc, max_age_days, updated_by, updated_at) VALUES(?,?,?,?,?,?,?)",
            (int(org_id), prov, 1 if enabled else 0, key_enc, days, who, ts),
        )
    return {"provider": prov, "enabled": bool(enabled), "has_key": bool(key_enc), "max_age_days": days, "updated_at": ts}


def list_providers(org_id: int) -> list[dict[str, Any]]:
    rows = {r["provider"]: r for r in q("SELECT * FROM threat_intel_providers WHERE org_id=?", (int(org_id),))}
    out = []
    for prov in PROVIDERS:
        r = rows.get(prov)
        out.append({
            "provider": prov,
            "label": {"abuseipdb": "AbuseIPDB v2", "greynoise": "GreyNoise Community v3", "otx": "AlienVault OTX", "rdap": "ARIN RDAP (IP/Org/CIDR)", "shodan_internetdb": "Shodan InternetDB"}.get(prov, prov),
            "enabled": bool(r["enabled"]) if r else False,
            "has_key": bool(r["api_key_enc"]) if r else False,
            "max_age_days": int(r["max_age_days"]) if r else 90,
            "updated_at": r["updated_at"] if r else "",
        })
    return out


def _get_cached(org_id: int, ip: str, provider: str) -> dict[str, Any] | None:
    rows = q(
        "SELECT * FROM threat_intel_cache WHERE org_id=? AND ip=? AND provider=? AND expires_at > ?",
        (int(org_id), ip, provider, now()),
    )
    if not rows:
        return None
    r = dict(rows[0])
    r["cached"] = True
    return r


def _store_cache(org_id: int, item: dict[str, Any]) -> dict[str, Any]:
    ts = now()
    exp = (datetime.now(timezone.utc) + timedelta(hours=CACHE_TTL_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ex(
        """INSERT INTO threat_intel_cache(
            org_id, ip, provider, risk_level, confidence_score, reports_or_pulses,
            country_code, isp_or_asn, usage_type, summary, raw_json, checked_at, expires_at
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(org_id, ip, provider) DO UPDATE SET
            risk_level=excluded.risk_level,
            confidence_score=excluded.confidence_score,
            reports_or_pulses=excluded.reports_or_pulses,
            country_code=excluded.country_code,
            isp_or_asn=excluded.isp_or_asn,
            usage_type=excluded.usage_type,
            summary=excluded.summary,
            raw_json=excluded.raw_json,
            checked_at=excluded.checked_at,
            expires_at=excluded.expires_at""",
        (
            int(org_id), item["ip"], item["provider"], item["risk_level"],
            int(item["confidence_score"]), int(item["reports_or_pulses"]),
            item.get("country_code", ""), item.get("isp_or_asn", ""),
            item.get("usage_type", ""), item.get("summary", ""),
            item.get("raw_json", "{}"), ts, exp,
        ),
    )
    out = dict(item)
    out["checked_at"] = ts
    out["expires_at"] = exp
    out["cached"] = False
    return out


def check_ip(
    *,
    org_id: int,
    ip_str: str,
    provider: str = "abuseipdb",
    force_refresh: bool = False,
    transport=None,
) -> dict[str, Any]:
    ip_obj = validate_public_ip(ip_str)
    ip = str(ip_obj)
    prov = (provider or "abuseipdb").strip().lower()
    if prov not in PROVIDERS:
        raise ValueError("Unsupported provider; choose abuseipdb or otx")

    if not force_refresh:
        hit = _get_cached(org_id, ip, prov)
        if hit:
            return {"ok": True, "item": hit, "http_status": 200, "cached": True}

    rows = q("SELECT * FROM threat_intel_providers WHERE org_id=? AND provider=?", (int(org_id), prov))
    if not rows or not rows[0]["enabled"]:
        return {"ok": False, "error": f"{prov} threat-intel provider is disabled (off by default)", "http_status": 0}
    api_key = _dec_key(rows[0]["api_key_enc"] or "")
    if not api_key and prov not in KEY_OPTIONAL_PROVIDERS:
        return {"ok": False, "error": f"{prov} API key is not configured", "http_status": 0}
    max_age = int(rows[0]["max_age_days"] or 90)

    with httpx.Client(timeout=15.0, follow_redirects=False, transport=transport) as cli:
        if prov == "abuseipdb":
            r = cli.get(
                ABUSEIPDB_URL,
                params={"ipAddress": ip, "maxAgeInDays": str(max_age)},
                headers={"Key": api_key, "Accept": "application/json"},
            )
            if r.status_code != 200:
                return {"ok": False, "error": f"AbuseIPDB HTTP {r.status_code}", "http_status": r.status_code}
            d = (r.json() or {}).get("data") or {}
            score = int(d.get("abuseConfidenceScore") or 0)
            reports = int(d.get("totalReports") or 0)
            cc = str(d.get("countryCode") or "")
            isp = str(d.get("isp") or "")
            usage = str(d.get("usageType") or "")
            wl = bool(d.get("isWhitelisted"))
            risk = "clean" if wl and score == 0 else _risk_from_score(score)
            summary = f"Score {score}/100 ({reports} reports); ISP: {isp or 'n/a'}; Usage: {usage or 'n/a'}"
            saved = _store_cache(org_id, {
                "ip": ip, "provider": prov, "risk_level": risk,
                "confidence_score": score, "reports_or_pulses": reports,
                "country_code": cc, "isp_or_asn": isp, "usage_type": usage,
                "summary": summary, "raw_json": json.dumps(d)[:4000],
            })
            return {"ok": True, "item": saved, "http_status": 200, "cached": False}

        if prov == "rdap":
            r = cli.get(RDAP_URL_TMPL.format(ip=ip), headers={"Accept": "application/rdap+json, application/json"})
            if r.status_code == 302 and r.headers.get("location"):
                loc = r.headers["location"]
                if loc.startswith("https://"):
                    r = cli.get(loc, headers={"Accept": "application/rdap+json, application/json"})
            if r.status_code != 200:
                return {"ok": False, "error": f"RDAP HTTP {r.status_code}", "http_status": r.status_code}
            d = r.json() if r.content else {}
            handle = str(d.get("handle") or "")
            name = str(d.get("name") or "")
            cc = str(d.get("country") or "")
            cidrs = []
            for c in d.get("cidr0_cidrs") or []:
                if isinstance(c, dict):
                    pfx = c.get("v4prefix") or c.get("v6prefix") or ""
                    ln = c.get("length")
                    if pfx and ln is not None:
                        cidrs.append(f"{pfx}/{ln}")
            org_name = ""
            for ent in d.get("entities") or []:
                va = ent.get("vcardArray") or []
                if isinstance(va, list) and len(va) >= 2 and isinstance(va[1], list):
                    for prop in va[1]:
                        if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "fn":
                            org_name = str(prop[3] or "")
                            break
                if org_name:
                    break
            isp = org_name or name or handle
            usage = ", ".join(cidrs[:3]) or str(d.get("type") or "")
            summary = f"RDAP: {isp or 'n/a'} ({handle or 'no-handle'}); CIDR: {usage or 'n/a'}; Country: {cc or 'n/a'}"
            saved = _store_cache(org_id, {
                "ip": ip, "provider": prov, "risk_level": "clean",
                "confidence_score": 0, "reports_or_pulses": len(cidrs),
                "country_code": cc, "isp_or_asn": isp, "usage_type": usage,
                "summary": summary, "raw_json": json.dumps({"handle": handle, "name": name, "country": cc, "cidrs": cidrs, "org": org_name})[:4000],
            })
            return {"ok": True, "item": saved, "http_status": 200, "cached": False}

        if prov == "greynoise":
            hdrs = {"Accept": "application/json"}
            if api_key:
                hdrs["key"] = api_key
            r = cli.get(GREYNOISE_URL_TMPL.format(ip=ip), headers=hdrs)
            if r.status_code not in (200, 404):
                return {"ok": False, "error": f"GreyNoise HTTP {r.status_code}", "http_status": r.status_code}
            d = r.json() if r.content else {}
            noise = bool(d.get("noise"))
            riot = bool(d.get("riot"))
            cls = str(d.get("classification") or ("benign" if riot else "unknown")).lower()
            name = str(d.get("name") or "")
            if cls == "malicious":
                score, risk = 85, "high"
            elif noise and not riot:
                score, risk = 40, "medium"
            else:
                score, risk = 0, "clean"
            summary = f"GreyNoise: class={cls}, noise={noise}, riot={riot}" + (f" ({name})" if name else "")
            saved = _store_cache(org_id, {
                "ip": ip, "provider": prov, "risk_level": risk,
                "confidence_score": score, "reports_or_pulses": 1 if noise else 0,
                "country_code": "", "isp_or_asn": name, "usage_type": cls,
                "summary": summary, "raw_json": json.dumps(d)[:4000],
            })
            return {"ok": True, "item": saved, "http_status": r.status_code, "cached": False}

        if prov == "ipinfo":
            r = cli.get(
                IPINFO_URL_TMPL.format(ip=ip),
                headers={"Authorization": f"Bearer {api_key}", "Accept": "application/json"},
            )
            if r.status_code != 200:
                return {"ok": False, "error": f"IPinfo HTTP {r.status_code}", "http_status": r.status_code}
            d = r.json() or {}
            cc = str(d.get("country") or "")
            org = str(d.get("org") or d.get("as_name") or "")
            city = str(d.get("city") or "")
            region = str(d.get("region") or "")
            loc_str = ", ".join(x for x in (city, region, cc) if x)
            anycast = bool(d.get("anycast"))
            usage = "anycast" if anycast else str(d.get("hostname") or "")
            summary = f"IPinfo: {org or 'n/a'}; Location: {loc_str or 'n/a'}" + (" (anycast)" if anycast else "")
            saved = _store_cache(org_id, {
                "ip": ip, "provider": prov, "risk_level": "clean",
                "confidence_score": 0, "reports_or_pulses": 0,
                "country_code": cc, "isp_or_asn": org, "usage_type": usage,
                "summary": summary, "raw_json": json.dumps(d)[:4000],
            })
            return {"ok": True, "item": saved, "http_status": 200, "cached": False}

        if prov == "virustotal":
            r = cli.get(
                VIRUSTOTAL_URL_TMPL.format(ip=ip),
                headers={"x-apikey": api_key, "Accept": "application/json"},
            )
            if r.status_code != 200:
                return {"ok": False, "error": f"VirusTotal HTTP {r.status_code}", "http_status": r.status_code}
            attrs = ((r.json() or {}).get("data") or {}).get("attributes") or {}
            stats = attrs.get("last_analysis_stats") or {}
            mal = int(stats.get("malicious") or 0)
            susp = int(stats.get("suspicious") or 0)
            harmless = int(stats.get("harmless") or 0)
            score = min(100, mal * 20 + susp * 10)
            risk = _risk_from_score(score)
            cc = str(attrs.get("country") or "")
            asn = attrs.get("asn")
            owner = str(attrs.get("as_owner") or "")
            isp = (f"AS{asn} {owner}".strip() if asn else owner)
            summary = f"VirusTotal: malicious={mal}, suspicious={susp}, harmless={harmless}; ASN: {isp or 'n/a'}"
            saved = _store_cache(org_id, {
                "ip": ip, "provider": prov, "risk_level": risk,
                "confidence_score": score, "reports_or_pulses": mal + susp,
                "country_code": cc, "isp_or_asn": isp,
                "usage_type": str(attrs.get("network") or ""),
                "summary": summary,
                "raw_json": json.dumps({"asn": asn, "as_owner": owner, "country": cc, "network": attrs.get("network"), "last_analysis_stats": stats})[:4000],
            })
            return {"ok": True, "item": saved, "http_status": 200, "cached": False}

        if prov == "shodan_internetdb":
            r = cli.get(SHODAN_INTERNETDB_URL_TMPL.format(ip=ip), headers={"Accept": "application/json"})
            if r.status_code not in (200, 404):
                return {"ok": False, "error": f"Shodan InternetDB HTTP {r.status_code}", "http_status": r.status_code}
            d = r.json() if r.status_code == 200 and r.content else {}
            ports = d.get("ports") or []
            vulns = d.get("vulns") or []
            tags = d.get("tags") or []
            hostnames = d.get("hostnames") or []
            score = min(100, len(vulns) * 20) if vulns else (15 if "compromised" in tags or "malware" in tags else 0)
            risk = _risk_from_score(score)
            summary = f"Open ports: {len(ports)}; CVEs: {len(vulns)}; Tags: {', '.join(tags[:5]) or 'none'}"
            saved = _store_cache(org_id, {
                "ip": ip, "provider": prov, "risk_level": risk,
                "confidence_score": score, "reports_or_pulses": len(vulns),
                "country_code": "", "isp_or_asn": ", ".join(hostnames[:2]),
                "usage_type": ", ".join(str(x) for x in ports[:8]),
                "summary": summary, "raw_json": json.dumps(d)[:4000],
            })
            return {"ok": True, "item": saved, "http_status": r.status_code, "cached": False}

        # AlienVault OTX v1
        kind = "IPv6" if isinstance(ip_obj, ipaddress.IPv6Address) else "IPv4"
        r = cli.get(
            OTX_URL_TMPL.format(kind=kind, ip=ip),
            headers={"X-OTX-API-KEY": api_key, "Accept": "application/json"},
        )
        if r.status_code != 200:
            return {"ok": False, "error": f"AlienVault OTX HTTP {r.status_code}", "http_status": r.status_code}
        d = r.json() or {}
        pulses = int(((d.get("pulse_info") or {}).get("count")) or 0)
        score = min(100, pulses * 15) if pulses > 0 else 0
        cc = str(d.get("country_code") or "")
        asn = str(d.get("asn") or "")
        risk = _risk_from_score(score)
        summary = f"{pulses} OTX pulse(s); ASN: {asn or 'n/a'}; Country: {cc or 'n/a'}"
        saved = _store_cache(org_id, {
            "ip": ip, "provider": prov, "risk_level": risk,
            "confidence_score": score, "reports_or_pulses": pulses,
            "country_code": cc, "isp_or_asn": asn, "usage_type": "",
            "summary": summary, "raw_json": json.dumps({k: d.get(k) for k in ("indicator", "country_code", "asn", "reputation", "pulse_info")})[:4000],
        })
        return {"ok": True, "item": saved, "http_status": 200, "cached": False}


def list_cache(org_id: int, limit: int = 100, provider: str = "", risk_level: str = "", search: str = "") -> list[dict[str, Any]]:
    sql = "SELECT ip, provider, risk_level, confidence_score, reports_or_pulses, country_code, isp_or_asn, usage_type, summary, checked_at FROM threat_intel_cache WHERE org_id=?"
    args: list[Any] = [int(org_id)]
    if provider:
        sql += " AND provider=?"
        args.append(provider.strip().lower())
    if risk_level:
        sql += " AND risk_level=?"
        args.append(risk_level.strip().lower())
    if search:
        sql += " AND (ip LIKE ? OR isp_or_asn LIKE ? OR summary LIKE ?)"
        pat = f"%{search.strip()}%"
        args.extend([pat, pat, pat])
    sql += " ORDER BY checked_at DESC LIMIT ?"
    args.append(max(1, min(500, int(limit or 100))))
    return [dict(r) for r in q(sql, tuple(args))]


@router.get("/security/threat-intel")
def threat_intel_page(request: Request, msg: str = "", err: str = "", u=Depends(user)):
    require(u, *ALLOWED_ROLES)
    oid = _scope_org(u)
    return T.TemplateResponse(request, "threat_intel.html", {
        "u": u,
        "providers": list_providers(oid),
        "items": list_cache(oid, limit=100),
        "msg": msg,
        "err": err,
    })


@router.post("/security/threat-intel/config")
def threat_intel_config(
    provider: str = Form(...),
    enabled: str = Form(""),
    api_key: str = Form(""),
    max_age_days: int = Form(90),
    u=Depends(user),
):
    require(u, "ISSO", "Network", "Server")
    oid = _scope_org(u)
    try:
        res = save_provider(
            org_id=oid,
            provider=provider,
            enabled=(enabled in ("1", "on", "true", "yes")),
            api_key=api_key,
            max_age_days=max_age_days,
            who=u.get("username", "user"),
        )
    except ValueError as e:
        return go(f"/security/threat-intel?err={str(e)}")
    audit(u, "threat_intel_config", f"{res['provider']} enabled={res['enabled']}")
    return go("/security/threat-intel?msg=Provider+settings+saved")


@router.post("/security/threat-intel/check")
def threat_intel_check_web(
    ip: str = Form(...),
    provider: str = Form("abuseipdb"),
    force_refresh: str = Form(""),
    u=Depends(user),
):
    require(u, *ALLOWED_ROLES)
    oid = _scope_org(u)
    try:
        res = check_ip(
            org_id=oid,
            ip_str=ip,
            provider=provider,
            force_refresh=(force_refresh in ("1", "on", "true")),
        )
    except ValueError as e:
        return go(f"/security/threat-intel?err={str(e)}")
    if not res.get("ok"):
        return go(f"/security/threat-intel?err={res.get('error', 'Lookup failed')}")
    audit(u, "threat_intel_check", f"{provider} {ip} -> {res['item']['risk_level']}")
    return go("/security/threat-intel?msg=IP+reputation+checked")


@router.get("/api/v1/security/threat-intel")
def api_security_threat_intel(
    request: Request,
    provider: Optional[str] = None,
    risk_level: Optional[str] = None,
    org_id: Optional[int] = None,
    q_text: Optional[str] = None,
):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    oid = int(org_id) if org_id is not None else int(min(allowed))
    if oid not in allowed and 0 not in allowed:
        raise ApiError(403, "forbidden", "Organization not permitted for this token")
    items = list_cache(oid, limit=500, provider=provider or "", risk_level=risk_level or "", search=q_text or "")
    keep = {"ip", "provider", "risk_level", "confidence_score", "reports_or_pulses", "country_code", "isp_or_asn", "checked_at"}
    resp = apiq.listing_py(request, tok, "threat_intel", items, COLS_THREAT_INTEL, keep)
    payload = json.loads(resp.body)
    payload["providers"] = list_providers(oid)
    hdrs = {k: v for k, v in resp.headers.items() if k.lower() not in ("content-length", "content-type")}
    return Response(json.dumps(payload), media_type="application/json", headers=hdrs)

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
PROVIDERS = ("abuseipdb", "greynoise", "ipinfo", "otx", "rdap", "shodan_internetdb", "threatfox", "virustotal")
KEY_OPTIONAL_PROVIDERS = ("greynoise", "rdap", "shodan_internetdb")
RDAP_URL_TMPL = "https://rdap.arin.net/registry/ip/{ip}"
CACHE_TTL_HOURS = 24
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
OTX_URL_TMPL = "https://otx.alienvault.com/api/v1/indicators/{kind}/{ip}/general"
GREYNOISE_URL_TMPL = "https://api.greynoise.io/v3/community/{ip}"
IPINFO_URL_TMPL = "https://ipinfo.io/{ip}/json"
SHODAN_INTERNETDB_URL_TMPL = "https://internetdb.shodan.io/{ip}"
VIRUSTOTAL_URL_TMPL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"

COLS_THREAT_INTEL = [
    ("ip", "Queried public IPv4 or IPv6 address", "text"),
    ("provider", "Threat-intelligence provider (abuseipdb, greynoise, ipinfo, otx, rdap, shodan_internetdb, threatfox, or virustotal)", "text"),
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

        if prov == "threatfox":
            r = cli.post(
                THREATFOX_URL,
                headers={"Auth-Key": api_key, "Accept": "application/json"},
                json={"query": "search_ioc", "search_term": ip},
            )
            if r.status_code != 200:
                return {"ok": False, "error": f"ThreatFox HTTP {r.status_code}", "http_status": r.status_code}
            d = r.json() or {}
            qs = str(d.get("query_status") or "")
            rows = d.get("data") if isinstance(d.get("data"), list) else []
            hits = len(rows)
            max_conf = max((int(x.get("confidence_level") or 0) for x in rows if isinstance(x, dict)), default=0)
            malwares = sorted({str(x.get("malware_printable") or x.get("malware") or "") for x in rows if isinstance(x, dict) and (x.get("malware_printable") or x.get("malware"))})
            score = min(100, max(max_conf, hits * 25)) if hits else 0
            risk = _risk_from_score(score)
            summary = f"ThreatFox: {hits} IOC hit(s)" + (f" ({', '.join(malwares[:3])})" if malwares else f" (status={qs or 'no_result'})")
            saved = _store_cache(org_id, {
                "ip": ip, "provider": prov, "risk_level": risk,
                "confidence_score": score, "reports_or_pulses": hits,
                "country_code": "", "isp_or_asn": ", ".join(malwares[:2]),
                "usage_type": qs, "summary": summary,
                "raw_json": json.dumps({"query_status": qs, "hits": hits, "malwares": malwares[:5]})[:4000],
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


# ------------------------------------------------------------------ abuse.ch Live IOC Feeds (URLhaus, ThreatFox, MalwareBazaar)

_ABUSECH_ALLOWED_HOSTS = frozenset({
    "urlhaus-api.abuse.ch",
    "threatfox-api.abuse.ch",
    "mb-api.abuse.ch",
})
_ABUSECH_MAX_BYTES = 4 * 1024 * 1024

ABUSECH_IOC_SCHEMA = """
CREATE TABLE IF NOT EXISTS threat_intel_iocs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id INTEGER NOT NULL DEFAULT 0,
    feed TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    threat_type TEXT NOT NULL DEFAULT '',
    malware_family TEXT NOT NULL DEFAULT '',
    confidence INTEGER NOT NULL DEFAULT 75,
    first_seen TEXT NOT NULL DEFAULT '',
    reference_url TEXT NOT NULL DEFAULT '',
    synced_at TEXT NOT NULL,
    UNIQUE(org_id, feed, ioc_value)
);
CREATE INDEX IF NOT EXISTS ix_ti_iocs_org_feed ON threat_intel_iocs(org_id, feed, synced_at DESC);
"""


def _ensure_ioc_table() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(ABUSECH_IOC_SCHEMA)


def _abusech_request(
    method: str,
    url: str,
    auth_key: str,
    *,
    json_body: dict | None = None,
    form_body: dict | None = None,
    timeout: int = 15,
) -> dict:
    import urllib.parse

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _ABUSECH_ALLOWED_HOSTS:
        raise ValueError("abuse.ch URL is not on the approved HTTPS allow-list")
    if not (auth_key or "").strip():
        raise ValueError("ABUSECH_AUTH_KEY is not configured")

    headers = {
        "Auth-Key": auth_key.strip(),
        "Accept": "application/json",
        "User-Agent": "MMIT-ThreatIntel/1.0",
    }
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(method, url, headers=headers, json=json_body, data=form_body) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _ABUSECH_MAX_BYTES:
                    raise ValueError("abuse.ch response exceeded 4 MiB safety limit")
            return json.loads(buf.decode("utf-8", errors="replace"))


def sync_abusech_iocs(
    org_id: int = 0,
    *,
    auth_key: str | None = None,
    feeds: list[str] | None = None,
    limit_per_feed: int = 25,
    fetcher=None,
    audit_user=None,
) -> dict:
    """Sync recent IOCs from abuse.ch URLhaus, ThreatFox, and MalwareBazaar into org-scoped threat_intel_iocs."""
    import os
    _ensure_ioc_table()
    key = (auth_key if auth_key is not None else os.environ.get("ABUSECH_AUTH_KEY", "")).strip()
    if fetcher is None and not key:
        raise ValueError("Set ABUSECH_AUTH_KEY in environment before syncing abuse.ch IOC feeds")

    wanted = [f for f in (feeds or ["urlhaus", "threatfox", "malwarebazaar"]) if f in ("urlhaus", "threatfox", "malwarebazaar")]
    req_fn = fetcher or _abusech_request
    ts = now()
    lim = max(1, min(100, int(limit_per_feed)))
    counts: dict[str, int] = {}
    errors: dict[str, str] = {}
    total = 0

    for feed in wanted:
        rows_to_save: list[tuple[str, str, str, str, int, str, str]] = []
        try:
            if feed == "urlhaus":
                data = req_fn("GET", f"https://urlhaus-api.abuse.ch/v1/urls/recent/limit/{lim}/", key)
                for u in (data.get("urls") or [])[:lim]:
                    if not isinstance(u, dict) or not u.get("url"):
                        continue
                    rows_to_save.append((
                        "url",
                        str(u["url"])[:500],
                        str(u.get("threat") or "malware_download")[:80],
                        ",".join(str(x) for x in (u.get("tags") or [])[:4])[:120],
                        90,
                        str(u.get("date_added") or "")[:40],
                        str(u.get("urlhaus_reference") or "")[:300],
                    ))
            elif feed == "threatfox":
                data = req_fn("POST", "https://threatfox-api.abuse.ch/api/v1/", key, json_body={"query": "get_iocs", "days": 1})
                for item in (data.get("data") or [])[:lim]:
                    if not isinstance(item, dict) or not item.get("ioc"):
                        continue
                    rows_to_save.append((
                        str(item.get("ioc_type") or "ioc")[:40],
                        str(item["ioc"])[:500],
                        str(item.get("threat_type") or "")[:80],
                        str(item.get("malware_printable") or item.get("malware") or "")[:120],
                        int(item.get("confidence_level") or 75),
                        str(item.get("first_seen") or "")[:40],
                        str(item.get("reference") or "")[:300],
                    ))
            elif feed == "malwarebazaar":
                data = req_fn("POST", "https://mb-api.abuse.ch/api/v1/", key, form_body={"query": "get_recent", "selector": "time"})
                for sample in (data.get("data") or [])[:lim]:
                    if not isinstance(sample, dict) or not sample.get("sha256_hash"):
                        continue
                    rows_to_save.append((
                        "sha256",
                        str(sample["sha256_hash"])[:128],
                        str(sample.get("file_type") or "malware_sample")[:80],
                        str(sample.get("signature") or "unknown")[:120],
                        95,
                        str(sample.get("first_seen") or "")[:40],
                        f"https://bazaar.abuse.ch/sample/{sample['sha256_hash']}/"[:300],
                    ))
        except Exception as exc:
            errors[feed] = str(exc)[:140]
            counts[feed] = 0
            continue

        for ioc_type, ioc_value, threat_type, malware_family, conf, first_seen, ref_url in rows_to_save:
            ex(
                """
                INSERT INTO threat_intel_iocs
                    (org_id, feed, ioc_type, ioc_value, threat_type, malware_family, confidence, first_seen, reference_url, synced_at)
                VALUES (?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(org_id, feed, ioc_value) DO UPDATE SET
                    ioc_type=excluded.ioc_type,
                    threat_type=excluded.threat_type,
                    malware_family=excluded.malware_family,
                    confidence=excluded.confidence,
                    first_seen=excluded.first_seen,
                    reference_url=excluded.reference_url,
                    synced_at=excluded.synced_at
                """,
                (int(org_id), feed, ioc_type, ioc_value, threat_type, malware_family, int(conf), first_seen, ref_url, ts),
            )
        counts[feed] = len(rows_to_save)
        total += len(rows_to_save)

    if audit_user is not None:
        audit(audit_user, "threat_intel_abusech_sync", f"org={org_id} total={total} counts={counts} errors={len(errors)}")
    return {
        "provider": "abuse.ch",
        "org_id": int(org_id),
        "total_synced": total,
        "counts": counts,
        "errors": errors,
        "synced_at": ts,
    }


@router.post("/security/threat-intel/abusech/sync")
def threat_intel_abusech_sync_web(u=Depends(user)):
    require(u, *ALLOWED_ROLES)
    oid = _scope_org(u)
    try:
        res = sync_abusech_iocs(oid, audit_user=u)
    except Exception as exc:
        return go(f"/security/threat-intel?err={str(exc)[:140]}")
    return go(f"/security/threat-intel?msg=abuse.ch+synced+{res['total_synced']}+IOCs")


@router.get("/api/v1/security/threat-intel/iocs")
def api_security_threat_intel_iocs(request: Request, feed: str = "", limit: int = 100):
    tok = apiq.authenticate(request, "compliance:read")
    allowed = apiq.allowed_orgs(tok)
    if not allowed:
        raise ApiError(403, "forbidden", "Token has no organization access")
    _ensure_ioc_table()
    lim = max(1, min(500, int(limit)))
    rows = q(
        "SELECT org_id, feed, ioc_type, ioc_value, threat_type, malware_family, confidence, first_seen, reference_url, synced_at "
        "FROM threat_intel_iocs ORDER BY id DESC LIMIT ?",
        (lim,),
    )
    out = [
        dict(r) for r in rows
        if (int(r["org_id"]) in allowed or 0 in allowed) and (not feed or r["feed"] == feed)
    ]
    col_names = ["org_id", "feed", "ioc_type", "ioc_value", "threat_type", "malware_family", "confidence", "first_seen", "reference_url", "synced_at"]
    col_specs = [(c, c, "int" if c in ("org_id", "confidence") else "text") for c in col_names]
    return apiq.listing_py(request, tok, "threat_intel_iocs", out, col_specs, set(col_names))


# ------------------------------------------------------------------ NIST SP 800-63B Breached Password k-Anonymity Check (HIBP)

_HIBP_ALLOWED_HOSTS = frozenset({"api.pwnedpasswords.com"})
_HIBP_MAX_BYTES = 2 * 1024 * 1024


def fetch_hibp_range(prefix5: str, *, base_url: str = "https://api.pwnedpasswords.com", timeout: int = 10) -> dict[str, int]:
    """Query HIBP Pwned Passwords k-Anonymity range API using only a 5-char uppercase SHA-1 prefix."""
    import re
    import urllib.parse
    import httpx

    pfx = (prefix5 or "").strip().upper()
    if not re.fullmatch(r"[0-9A-F]{5}", pfx):
        raise ValueError("SHA-1 prefix must be exactly 5 hexadecimal characters")
    url = (base_url or "https://api.pwnedpasswords.com").rstrip("/") + f"/range/{pfx}"
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _HIBP_ALLOWED_HOSTS:
        raise ValueError("HIBP base URL must be https://api.pwnedpasswords.com")

    counts: dict[str, int] = {}
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "GET",
            url,
            headers={"Add-Padding": "true", "User-Agent": "MMIT-NIST-800-63B/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _HIBP_MAX_BYTES:
                    raise ValueError("HIBP range response exceeded 2 MiB safety limit")
            for line in buf.decode("utf-8", errors="replace").splitlines():
                if ":" not in line:
                    continue
                sfx, cnt = line.split(":", 1)
                try:
                    n = int(cnt.strip())
                except ValueError:
                    continue
                if n > 0:
                    counts[sfx.strip().upper()] = n
    return counts


def check_password_breached(password: str, *, fetcher=None) -> dict:
    """Evaluate a password against NIST SP 800-63B breached-password guidance via k-Anonymity (never transmits plaintext or full hash)."""
    import hashlib

    if not password:
        raise ValueError("Password must not be empty")
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    fn = fetcher or fetch_hibp_range
    hits = fn(prefix)
    count = int(hits.get(suffix, 0))
    return {
        "provider": "haveibeenpwned/k-anonymity",
        "standard": "NIST SP 800-63B 5.1.1",
        "sha1_prefix": prefix,
        "breached": count > 0,
        "breach_count": count,
        "nist_800_63b_compliant": count == 0 and len(password) >= 8,
    }


@router.post("/api/v1/security/password-breach-check")
async def api_password_breach_check(request: Request):
    from fastapi.responses import JSONResponse
    from . import apiq
    from .apiq import ApiError

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)

    body = await request.json()
    if not isinstance(body, dict):
        raise ApiError(400, "invalid_request", "JSON object body required")
    pw = str(body.get("password") or "")
    if not pw:
        raise ApiError(400, "invalid_request", "password is required")
    if len(pw) > 256:
        raise ApiError(400, "invalid_request", "password exceeds 256 character limit")
    try:
        result = check_password_breached(pw)
    except Exception as exc:
        raise ApiError(502, "upstream_error", f"HIBP k-Anonymity check failed: {str(exc)[:120]}")
    return JSONResponse(result)


# ------------------------------------------------------------------ MITRE ATT&CK STIX 2.1 Live Catalog Sync

_MITRE_SCHEMA = """
CREATE TABLE IF NOT EXISTS mitre_attack_collections (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    latest_version TEXT NOT NULL DEFAULT '',
    modified TEXT NOT NULL DEFAULT '',
    stix_url TEXT NOT NULL DEFAULT '',
    synced_at TEXT NOT NULL DEFAULT ''
);
"""

_MITRE_ALLOWED_HOSTS = frozenset({"raw.githubusercontent.com"})
_MITRE_MAX_BYTES = 2 * 1024 * 1024
_MITRE_INDEX_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"


def ensure_mitre_schema() -> None:
    from .. import db as _db
    with _db.conn() as c:
        c.executescript(_MITRE_SCHEMA)


def fetch_mitre_attack_index(*, url: str = _MITRE_INDEX_URL, timeout: int = 12) -> list[dict]:
    import urllib.parse
    import httpx

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _MITRE_ALLOWED_HOSTS:
        raise ValueError("MITRE ATT&CK index URL must be on https://raw.githubusercontent.com")
    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        with client.stream(
            "GET",
            url,
            headers={"Accept": "application/json", "User-Agent": "MMIT-MITRE-STIX/1.0"},
        ) as resp:
            resp.raise_for_status()
            buf = bytearray()
            for chunk in resp.iter_bytes():
                buf.extend(chunk)
                if len(buf) > _MITRE_MAX_BYTES:
                    raise ValueError("MITRE ATT&CK index exceeded 2 MiB safety limit")
            data = json.loads(buf.decode("utf-8", errors="replace"))
            return data.get("collections") or []


def sync_mitre_attack_catalog(*, fetcher=None, audit_user=None) -> dict:
    """Sync authoritative MITRE ATT&CK STIX 2.1 domain collections (Enterprise, Mobile, ICS) into SQLite."""
    from .. import db as _db
    ensure_mitre_schema()
    fn = fetcher or fetch_mitre_attack_index
    cols = fn()
    ts = now()
    synced = 0
    for col in cols:
        if not isinstance(col, dict) or not col.get("id"):
            continue
        versions = col.get("versions") or []
        latest = versions[0] if versions and isinstance(versions[0], dict) else {}
        _db.ex(
            "INSERT INTO mitre_attack_collections(id, name, description, latest_version, modified, stix_url, synced_at) "
            "VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET name=excluded.name, description=excluded.description, "
            "latest_version=excluded.latest_version, modified=excluded.modified, stix_url=excluded.stix_url, synced_at=excluded.synced_at",
            (
                str(col.get("id")),
                str(col.get("name") or ""),
                str(col.get("description") or "")[:400],
                str(latest.get("version") or ""),
                str(latest.get("modified") or ""),
                str(latest.get("url") or ""),
                ts,
            ),
        )
        synced += 1
    if audit_user is not None:
        audit(audit_user, f"MITRE ATT&CK STIX 2.1 catalog sync: collections={synced}")
    return {"provider": "mitre-attack/attack-stix-data", "collections_synced": synced, "synced_at": ts}


@router.post("/security/threat-intel/mitre/sync")
def threat_intel_mitre_sync(u=Depends(user)):
    require(u, *EDIT)
    res = sync_mitre_attack_catalog(audit_user=u)
    return JSONResponse(res)


@router.get("/api/v1/security/threat-intel/mitre")
def api_threat_intel_mitre(request: Request):
    from . import apiq
    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, *VIEW)
    from .. import db as _db
    ensure_mitre_schema()
    rows = _db.q("SELECT id, name, description, latest_version, modified, stix_url, synced_at FROM mitre_attack_collections ORDER BY name ASC")
    return JSONResponse({"collections": [dict(r) for r in rows], "count": len(rows)})


def audit_threat_intel_ioc_hygiene(max_provider_age_days: int = 180) -> dict:
    """NIST SP 800-53 SI-4 / SI-5, CISA AIS & MITRE ATT&CK Threat-Intel Provider, IOC Correlation & Malicious IP Exposure Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_provider_age_days = max(7, min(int(max_provider_age_days or 180), 730))

    try:
        providers = q("SELECT id, provider, enabled, max_age_days FROM threat_intel_providers")
    except Exception:
        providers = []
    try:
        high_risk_ips = q(
            "SELECT id, ip, provider, risk_level, confidence_score FROM threat_intel_cache "
            "WHERE LOWER(COALESCE(risk_level, '')) IN ('high', 'critical', 'malicious') AND COALESCE(confidence_score, 0) >= 75"
        )
    except Exception:
        high_risk_ips = []
    try:
        iocs = q("SELECT id, feed, ioc_type, ioc_value, malware_family, confidence FROM threat_intel_iocs WHERE COALESCE(confidence, 0) >= 80")
    except Exception:
        iocs = []
    try:
        asset_ips = {str(r.get("ip") or "").strip(): str(r.get("name") or f"asset-{r.get('id')}") for r in q("SELECT id, name, ip FROM assets WHERE COALESCE(ip, '') != ''")}
    except Exception:
        asset_ips = {}

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    for p in providers:
        if int(p.get("enabled") or 0) and int(p.get("max_age_days") or 90) > max_provider_age_days:
            _add(
                "medium",
                "NIST SI-5 / CISA AIS",
                "TI_PROVIDER_STALE_WINDOW",
                f"threat_intel_provider:{p.get('provider')}",
                f"Threat-intel provider '{p.get('provider')}' allows lookback/cache age of {p.get('max_age_days')}d (threshold {max_provider_age_days}d).",
                "Tighten threat-intel provider max_age_days to <= 90 days for timely IOC freshness.",
            )

    if high_risk_ips:
        _add(
            "high",
            "NIST SI-4 / MITRE ATT&CK",
            "TI_HIGH_RISK_IP_HITS",
            "threat_intel_cache",
            f"{len(high_risk_ips)} high-confidence malicious/high-risk IP reputation hit(s) recorded in threat_intel_cache.",
            "Block confirmed malicious indicators on perimeter firewalls and investigate any internal connections.",
        )

    matched_assets = 0
    for ioc in iocs:
        val = str(ioc.get("ioc_value") or "").strip()
        if val and val in asset_ips:
            matched_assets += 1
            _add(
                "critical",
                "NIST SI-4 / IR-4 / CISA AIS",
                "TI_ASSET_IOC_MATCH",
                f"asset:{asset_ips[val]}:{val}",
                f"Active asset '{asset_ips[val]}' ({val}) matches high-confidence IOC from feed '{ioc.get('feed')}' ({ioc.get('malware_family') or ioc.get('ioc_type')}).",
                "Isolate the affected host immediately and trigger incident response triage.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 SI-4 / SI-5 / IR-4",
            "CISA Automated Indicator Sharing (AIS)",
            "MITRE ATT&CK Threat-Intel Correlation",
        ],
        "thresholds": {
            "max_provider_age_days": max_provider_age_days,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "providers_configured": len(providers),
            "high_risk_ip_hits": len(high_risk_ips),
            "high_confidence_iocs": len(iocs),
            "asset_ioc_matches": matched_assets,
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _threat_intel_ioc_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Threat-Intel IOC Correlation & Reputation Hygiene Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Telemetry:** providers={s['providers_configured']}, high_risk_ips={s['high_risk_ip_hits']}, high_conf_iocs={s['high_confidence_iocs']}, asset_matches={s['asset_ioc_matches']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | SI-4 / SI-5 | CLEAN | threat_intel | Zero active asset IOC matches, malicious IP bursts, or stale provider windows |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/threat-intel-ioc-audit")
def api_threat_intel_ioc_audit(request: Request, max_provider_age_days: int = 180, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require, user
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_threat_intel_ioc_hygiene(max_provider_age_days=max_provider_age_days)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_threat_intel_ioc_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)

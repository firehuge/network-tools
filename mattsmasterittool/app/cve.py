import httpx, os, re
from .db import q, ex, now
from . import alerts
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# Map our vendor names to KEV vendorProject names / product keywords
def _norm(s): return re.sub(r"[^a-z0-9]", "", (s or "").lower())

def kev_sync():
    r = httpx.get(KEV_URL, timeout=30, follow_redirects=True); r.raise_for_status()
    vulns = r.json()["vulnerabilities"]; hits = skipped = 0
    assets = q("SELECT * FROM assets")
    for v in vulns:
        ex("""INSERT INTO cves(cve_id,summary,cvss,severity,kev,kev_due,published,source) VALUES(?,?,NULL,'KEV',1,?,?,'cisa-kev')
              ON CONFLICT(cve_id) DO UPDATE SET kev=1, kev_due=excluded.kev_due, kev_added=COALESCE(kev_added, excluded.published)""",
           (v["cveID"], f"{v['vendorProject']} {v['product']}: {v['vulnerabilityName']}", v.get("dueDate"), v.get("dateAdded")))
        vp, prod = _norm(v["vendorProject"]), _norm(v["product"])
        for a in assets:
            av = _norm(a["vendor"]); am = _norm(a["model"]) + _norm(a["os_version"])
            if av and (vp in av or av in vp) and prod and (prod in am or _norm(a["os_version"].split()[0] if a["os_version"] else "") == prod):
                conf = evaluate(a, v["cveID"])
                if conf == "not affected": skipped += 1; continue
                if link(a["id"], v["cveID"], conf): hits += 1
    for a in q("""SELECT a.name, COUNT(*) n FROM asset_cves ac JOIN assets a ON a.id=ac.asset_id JOIN cves c ON c.cve_id=ac.cve_id
                  WHERE c.kev=1 AND ac.status='Open' AND ac.confidence='confirmed' GROUP BY a.id"""):
        alerts.fire("KEV", "critical", f"{a['name']} has {a['n']} open CISA KEV (actively exploited) CVEs")
    try:
        from .p4 import bod2604; bod2604.refresh()   # new KEV entries shorten BOD 26-04 due dates
    except Exception: pass
    return {"kev_total": len(vulns), "new_matches": hits, "skipped": skipped}

def resolve_nvd_api_key(api_key=None):
    """Return NVD 2.0 API key from explicit arg, DB settings, or NVD_API_KEY env var."""
    if api_key and str(api_key).strip():
        return str(api_key).strip()
    try:
        row = q("SELECT v FROM settings WHERE k='nvd_api_key'", one=True)
        if row and (row.get("v") or "").strip():
            return row["v"].strip()
    except Exception:
        pass
    env_k = (os.environ.get("NVD_API_KEY") or "").strip()
    return env_k or None

def nvd_test_key(api_key=None, timeout=15.0):
    """Opt-in live check against NIST NVD 2.0 API (never returns or logs the key)."""
    key = resolve_nvd_api_key(api_key)
    h = {"apiKey": key} if key else {}
    r = httpx.get(NVD_URL, params={"cveId": "CVE-2021-44228"}, headers=h, timeout=timeout)
    r.raise_for_status()
    data = r.json()
    return {
        "ok": True,
        "key_used": bool(key),
        "rate_limit": "50 req/30s" if key else "5 req/30s",
        "total_results": int(data.get("totalResults") or 0),
        "cve_id": "CVE-2021-44228",
    }

def nvd_search(asset_id, api_key=None, limit=50):
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True)
    kw = a['os_version'] or f"{a['vendor'].split()[0]} {a['model']}"
    key = resolve_nvd_api_key(api_key)
    h = {"apiKey": key} if key else {}
    r = httpx.get(NVD_URL, params={"keywordSearch": kw, "resultsPerPage": limit}, headers=h, timeout=40); r.raise_for_status()
    n = 0
    for item in r.json().get("vulnerabilities", []):
        c = item["cve"]; m = c.get("metrics", {})
        score = sev = None
        for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if m.get(k):
                d = m[k][0]["cvssData"]; score = d.get("baseScore"); sev = d.get("baseSeverity") or m[k][0].get("baseSeverity"); break
        desc = next((x["value"] for x in c.get("descriptions", []) if x["lang"] == "en"), "")
        ex("""INSERT INTO cves(cve_id,summary,cvss,severity,kev,published,source) VALUES(?,?,?,?,0,?,'nvd')
              ON CONFLICT(cve_id) DO UPDATE SET cvss=COALESCE(excluded.cvss,cvss), severity=CASE WHEN severity='KEV' THEN excluded.severity ELSE COALESCE(excluded.severity,severity) END,
              summary=CASE WHEN source='cisa-kev' THEN summary ELSE excluded.summary END""",
           (c["id"], desc[:500], score, sev, c.get("published", "")[:10]))
        store_cpes(c["id"], c.get("configurations", []))
        conf = evaluate(a, c["id"])
        if conf == "not affected": continue
        link(asset_id, c["id"], conf); n += 1
    return {"keyword": kw, "cves": n}


# ---------- version-aware matching (CPE ranges from NVD) ----------
def parse_version(s):
    m = re.search(r"(\d+(?:\.\d+)*)", s or "")
    return tuple(int(x) for x in m.group(1).split(".")) if m else None

def _cmp(a, b):
    n = max(len(a), len(b)); a = a + (0,) * (n - len(a)); b = b + (0,) * (n - len(b))
    return (a > b) - (a < b)

def in_range(v, row):
    """v: version tuple. row: dict with version/vsi/vse/vei/vee strings (NVD cpeMatch)."""
    pv = lambda x: parse_version(x) if x else None
    exact = row.get("version")
    if exact and exact not in ("*", "-"):
        e = pv(exact)
        return e is not None and e[:len(v)] == v[:len(e)]
    for k, ok in (("vsi", lambda c: c >= 0), ("vse", lambda c: c > 0), ("vei", lambda c: c <= 0), ("vee", lambda c: c < 0)):
        b = pv(row.get(k))
        if b is not None and not ok(_cmp(v, b)): return False
    return True

def store_cpes(cve_id, configurations):
    ex("DELETE FROM cve_cpes WHERE cve_id=?", (cve_id,))
    for cfg in configurations or []:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"): continue
                p = m["criteria"].split(":")  # cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:...
                if len(p) < 6: continue
                ex("INSERT INTO cve_cpes(cve_id,vendor,product,version,vsi,vse,vei,vee) VALUES(?,?,?,?,?,?,?,?)",
                   (cve_id, p[3], p[4], p[5], m.get("versionStartIncluding"), m.get("versionStartExcluding"), m.get("versionEndIncluding"), m.get("versionEndExcluding")))

def evaluate(a, cve_id):
    """confirmed = asset version inside an NVD affected range; not affected = product matches but version outside every range;
    possible = no CPE data or no version on the asset (name match only)."""
    rows = q("SELECT * FROM cve_cpes WHERE cve_id=?", (cve_id,))
    if not rows: return "possible"
    av = _norm(a.get("vendor")); hay = _norm(a.get("model")) + _norm(a.get("os_version"))
    mine = [r for r in rows if (_norm(r["vendor"])[:6] in av or av[:6] in _norm(r["vendor"])) and
            (_norm(r["product"]) in hay or any(t and t in _norm(r["product"]) for t in [_norm((a.get("os_version") or "").split()[0] if a.get("os_version") else "")]))]
    if not mine: return "possible"
    v = parse_version(a.get("os_version"))
    if not v: return "possible"
    return "confirmed" if any(in_range(v, r) for r in mine) else "not affected"

def link(asset_id, cve_id, conf):
    new = ex("INSERT OR IGNORE INTO asset_cves(asset_id,cve_id,confidence) VALUES(?,?,?)", (asset_id, cve_id, conf))
    ex("UPDATE asset_cves SET confidence=? WHERE asset_id=? AND cve_id=? AND confidence!='scanner'", (conf, asset_id, cve_id))
    return new

def verify_asset(asset_id, api_key=None, limit=10, fetch=None):
    """Pull CPE ranges from NVD for this asset's 'possible' CVEs and re-grade them. Not-affected ones become False Positive."""
    import time
    a = q("SELECT * FROM assets WHERE id=?", (asset_id,), one=True)
    todo = q("""SELECT ac.cve_id FROM asset_cves ac WHERE ac.asset_id=? AND ac.confidence='possible'
                AND NOT EXISTS(SELECT 1 FROM cve_cpes p WHERE p.cve_id=ac.cve_id) LIMIT ?""", (asset_id, limit))
    key = resolve_nvd_api_key(api_key)
    h = {"apiKey": key} if key else {}
    for t in todo:
        if fetch: cfg = fetch(t["cve_id"])
        else:
            r = httpx.get(NVD_URL, params={"cveId": t["cve_id"]}, headers=h, timeout=40); r.raise_for_status()
            v = r.json().get("vulnerabilities", []); cfg = v[0]["cve"].get("configurations", []) if v else []
            time.sleep(0.7 if key else 6)
        store_cpes(t["cve_id"], cfg)
    out = {"confirmed": 0, "not affected": 0, "possible": 0}
    for t in q("SELECT cve_id FROM asset_cves WHERE asset_id=? AND confidence IN ('possible','confirmed','not affected')", (asset_id,)):
        c = evaluate(a, t["cve_id"]); out[c] += 1
        ex("UPDATE asset_cves SET confidence=?, status=CASE WHEN ?='not affected' AND status='Open' THEN 'False Positive' ELSE status END WHERE asset_id=? AND cve_id=?",
           (c, c, asset_id, t["cve_id"]))
    out["fetched"] = len(todo); return out

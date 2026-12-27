"""Per-customer / per-device patch & CVE posture from existing vulnscan + asset_cves data.

Tenant-isolated. Read-only view — nothing installs patches automatically.
Links into findings remediation and POA&M.
"""
from __future__ import annotations
import json
import datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Query
from fastapi.responses import HTMLResponse
from ..db import q, now
from ..main import user, require, render
from . import tenancy as ten

router = APIRouter()
ROLES = ("Network", "ISSO", "Server", "Admin", "Finance", "Auditor")

def _orgs_for(u):
    if u.get("is_platform_admin"):
        return ten.q_raw("SELECT id, name FROM orgs ORDER BY name")
    sc = ten.scope_for_user(u["username"]) or {}
    allowed = sc.get("allowed") or set()
    return [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in allowed]

def _require_org(u, org_id: int):
    if u.get("is_platform_admin"):
        o = ten.q_raw("SELECT * FROM orgs WHERE id=?", (org_id,))
        if not o: raise HTTPException(404, "Customer not found")
        return o[0]
    ten.require_org_access(u, org_id, write=False)
    o = q("SELECT * FROM orgs WHERE id=?", (org_id,), one=True)
    if not o: raise HTTPException(404, "Customer not found")
    return o

def build_posture(org_id: int):
    """Aggregate open CVEs for assets in org from vs_findings (preferred) + asset_cves/cves."""
    assets = ten.q_raw(
        "SELECT id, name, type, ip, status, last_seen FROM assets WHERE org_id=? AND COALESCE(demo,0)=0 ORDER BY name",
        (org_id,))
    aids = [a["id"] for a in assets]
    by_id = {a["id"]: a for a in assets}
    rows = []

    if aids:
        ph = ",".join("?" * len(aids))
        # Vulnscan findings (richer: kev, cvss, age, pkg, fixed)
        aids_j = json.dumps([int(x) for x in aids])
        vs = ten.q_raw(
            """SELECT f.id, f.asset_id, f.cve, f.pkg, f.installed, f.fixed, f.cvss, f.epss, f.kev,
                      f.priority, f.risk, f.status, f.first_seen, f.last_seen, t.host
               FROM vs_findings f
               LEFT JOIN vs_targets t ON t.id=f.target_id
               WHERE f.status='Open' AND f.asset_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?))
               ORDER BY f.kev DESC, f.cvss DESC, f.first_seen""",
            (aids_j,))
        seen = set()
        for f in vs:
            key = (f["asset_id"], f["cve"], f.get("pkg") or "")
            seen.add((f["asset_id"], f["cve"]))
            age = _age_days(f.get("first_seen"))
            rows.append({
                "source": "vulnscan", "finding_id": f["id"], "asset_id": f["asset_id"],
                "asset": (by_id.get(f["asset_id"]) or {}).get("name") or f.get("host") or "?",
                "cve": f["cve"], "pkg": f.get("pkg"), "installed": f.get("installed"),
                "fixed": f.get("fixed"), "cvss": f.get("cvss"), "epss": f.get("epss"),
                "kev": int(f.get("kev") or 0), "priority": f.get("priority") or "",
                "first_seen": f.get("first_seen"), "age_days": age,
            })
        # asset_cves not already covered by vs_findings
        ac = ten.q_raw(
            """SELECT ac.asset_id, ac.cve_id, ac.status, ac.confidence, c.cvss, c.severity, c.kev, c.summary
               FROM asset_cves ac
               LEFT JOIN cves c ON c.cve_id=ac.cve_id
               WHERE ac.asset_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) AND COALESCE(ac.status,'Open')='Open'
               ORDER BY COALESCE(c.kev,0) DESC, COALESCE(c.cvss,0) DESC""",
            (aids_j,))
        for r in ac:
            if (r["asset_id"], r["cve_id"]) in seen: continue
            rows.append({
                "source": "asset_cves", "finding_id": None, "asset_id": r["asset_id"],
                "asset": (by_id.get(r["asset_id"]) or {}).get("name") or "?",
                "cve": r["cve_id"], "pkg": None, "installed": None, "fixed": None,
                "cvss": r.get("cvss"), "epss": None, "kev": int(r.get("kev") or 0),
                "priority": r.get("severity") or "", "first_seen": None, "age_days": None,
                "confidence": r.get("confidence"), "summary": r.get("summary"),
            })

    # Summaries
    sev = {"critical": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0, "kev": 0}
    for r in rows:
        if r["kev"]: sev["kev"] += 1
        c = r.get("cvss")
        try: c = float(c) if c is not None else None
        except Exception: c = None
        if c is None: sev["unknown"] += 1
        elif c >= 9: sev["critical"] += 1
        elif c >= 7: sev["high"] += 1
        elif c >= 4: sev["medium"] += 1
        else: sev["low"] += 1

    by_asset = {}
    for r in rows:
        by_asset.setdefault(r["asset_id"], {"asset": r["asset"], "n": 0, "kev": 0, "crit": 0})
        by_asset[r["asset_id"]]["n"] += 1
        if r["kev"]: by_asset[r["asset_id"]]["kev"] += 1
        try:
            if float(r.get("cvss") or 0) >= 9: by_asset[r["asset_id"]]["crit"] += 1
        except Exception: pass

    return {
        "assets": assets, "rows": rows, "sev": sev,
        "by_asset": sorted(by_asset.values(), key=lambda x: (-x["kev"], -x["crit"], -x["n"], x["asset"])),
        "generated": now(),
    }

def _age_days(ts):
    if not ts: return None
    try:
        d = dt.datetime.fromisoformat(str(ts)[:19].replace(" ", "T"))
        return max(0, (dt.datetime.now() - d).days)
    except Exception:
        return None

@router.get("/posture/cve", response_class=HTMLResponse)
def cve_posture(request: Request, u=Depends(user), org: int = 0, kev: int = 0, msg: str = ""):
    require(u, *ROLES)
    if not org:   # Compliance phase 2: Patch status merged into Vulnerabilities > By device; the per-customer report (?org=) stays here
        from fastapi.responses import RedirectResponse
        if not request.query_params.get("pick"): return RedirectResponse("/vulnerabilities/by-device", 303)
        # ?pick=1: the customer picker, opened from the By device view, so the per-customer report stays reachable
    orgs = _orgs_for(u)
    data = None; org_row = None
    if org:
        org_row = _require_org(u, org)
        data = build_posture(org)
        if kev and data:
            data = {**data, "rows": [r for r in data["rows"] if r["kev"]]}
    return render(request, "cve_posture.html", u, orgs=orgs, org=org, org_row=org_row,
                  data=data, kev=kev, msg=msg)

JINJA = {}
CISA_KEV_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CISA_KEV_MAX_BYTES = 4 * 1024 * 1024


def fetch_cisa_kev_catalog(*, http_get=None, timeout: int = 15) -> dict:
    """Fetch official CISA Known Exploited Vulnerabilities JSON feed (zero-key, SSRF-locked, bounded 4 MiB)."""
    import json as _json

    if http_get is not None:
        raw = http_get(CISA_KEV_FEED_URL)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            CISA_KEV_FEED_URL,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-CISA-KEV/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _CISA_KEV_MAX_BYTES + 1]
        if len(body) > _CISA_KEV_MAX_BYTES:
            raise ValueError("CISA KEV feed exceeded 4 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    by_cve: dict[str, dict] = {}
    for v in data.get("vulnerabilities") or []:
        cid = str(v.get("cveID") or "").strip().upper()
        if not cid:
            continue
        by_cve[cid] = {
            "cve": cid,
            "vendor": str(v.get("vendorProject") or ""),
            "product": str(v.get("product") or ""),
            "date_added": str(v.get("dateAdded") or ""),
            "due_date": str(v.get("dueDate") or ""),
            "ransomware": str(v.get("knownRansomwareCampaignUse") or "").lower() == "known",
            "required_action": str(v.get("requiredAction") or ""),
        }
    return {
        "source_url": CISA_KEV_FEED_URL,
        "catalog_version": str(data.get("catalogVersion") or ""),
        "date_released": str(data.get("dateReleased") or ""),
        "count": len(by_cve),
        "by_cve": by_cve,
    }


def correlate_server_cves_with_cisa_kev(
    server_findings: list[dict],
    *,
    today: str | None = None,
    http_get=None,
) -> dict:
    """Correlate server CVE findings against live CISA KEV catalog and flag BOD 22-01 overdue & ransomware exposures."""
    import datetime as _dt

    cat = fetch_cisa_kev_catalog(http_get=http_get)
    by_cve = cat["by_cve"]
    ref_day = today or _dt.date.today().isoformat()
    matched = []
    overdue_count = 0
    ransomware_count = 0

    for item in server_findings or []:
        cid = str(item.get("cve") or "").strip().upper()
        kev = by_cve.get(cid)
        if not kev:
            continue
        due = kev["due_date"]
        overdue = bool(due and due < ref_day)
        if overdue:
            overdue_count += 1
        if kev["ransomware"]:
            ransomware_count += 1
        sev = "critical" if (overdue or kev["ransomware"]) else "high"
        matched.append({
            "severity": sev,
            "host": str(item.get("host") or ""),
            "cve": cid,
            "vendor": kev["vendor"],
            "product": kev["product"],
            "due_date": due,
            "bod2201_overdue": overdue,
            "known_ransomware": kev["ransomware"],
            "required_action": kev["required_action"],
        })

    score = max(0, 100 - overdue_count * 20 - ransomware_count * 10 - max(0, len(matched) - overdue_count) * 8)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.cisa_kev_exposure.v1",
        "catalog_version": cat["catalog_version"],
        "catalog_count": cat["count"],
        "reference_date": ref_day,
        "score": score,
        "grade": grade,
        "matched_kev_count": len(matched),
        "overdue_kev_count": overdue_count,
        "ransomware_kev_count": ransomware_count,
        "findings": matched,
    }
MITRE_CVE5_API_BASE = "https://cveawg.mitre.org/api/cve"
import re as _cve5_re
_MITRE_CVE_RE = _cve5_re.compile(r"^CVE-\d{4}-\d{4,7}$")
_MITRE_CVE_MAX_BYTES = 1024 * 1024


def fetch_mitre_cve_record(cve_id: str, *, http_get=None, timeout: int = 12) -> dict:
    """Fetch official MITRE CVE Services 5.0 JSON record (zero-key, SSRF-locked, 1 MiB max)."""
    import json as _json

    cid = (cve_id or "").strip().upper()
    if not _MITRE_CVE_RE.match(cid):
        raise ValueError(f"Invalid CVE identifier: {cve_id!r}")
    url = f"{MITRE_CVE5_API_BASE}/{cid}"

    if http_get is not None:
        raw = http_get(url)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.get(
            url,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-CVE5/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _MITRE_CVE_MAX_BYTES + 1]
        if len(body) > _MITRE_CVE_MAX_BYTES:
            raise ValueError("MITRE CVE 5.0 response exceeded 1 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    meta = data.get("cveMetadata") if isinstance(data.get("cveMetadata"), dict) else {}
    containers = data.get("containers") if isinstance(data.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}

    cvss_score = 0.0
    for m in cna.get("metrics") or []:
        if not isinstance(m, dict):
            continue
        for k in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            obj = m.get(k)
            if isinstance(obj, dict) and obj.get("baseScore") is not None:
                cvss_score = max(cvss_score, float(obj["baseScore"]))

    cwe_ids = []
    for pt in cna.get("problemTypes") or []:
        for desc in (pt.get("descriptions") or []) if isinstance(pt, dict) else []:
            cwe = str((desc or {}).get("cweId") or "").strip()
            if cwe and cwe not in cwe_ids:
                cwe_ids.append(cwe)

    cisa_ssvc = ""
    for adp in containers.get("adp") or []:
        if not isinstance(adp, dict):
            continue
        for m in adp.get("metrics") or []:
            other = (m.get("other") or {}) if isinstance(m, dict) else {}
            if str(other.get("type") or "").lower() == "ssvc":
                for opt in (other.get("content") or {}).get("options") or []:
                    if isinstance(opt, dict) and "Exploitation" in opt:
                        cisa_ssvc = str(opt["Exploitation"]).lower()

    return {
        "source_url": url,
        "cve": str(meta.get("cveId") or cid),
        "state": str(meta.get("state") or "UNKNOWN").upper(),
        "assigner": str(meta.get("assignerShortName") or ""),
        "date_published": str(meta.get("datePublished") or ""),
        "cvss_base_score": round(cvss_score, 1),
        "cwe_ids": cwe_ids[:10],
        "cisa_ssvc_exploitation": cisa_ssvc,
    }


def enrich_server_cves_with_mitre_cna(cve_ids: list[str], *, http_get=None) -> dict:
    """Enrich server CVE backlog with official MITRE CVE 5.0 CNA metadata, CVSS, CWEs, and CISA ADP SSVC exploitation."""
    records = []
    findings = []
    seen: set[str] = set()

    for raw_cid in cve_ids or []:
        cid = str(raw_cid or "").strip().upper()
        if not cid or cid in seen:
            continue
        seen.add(cid)
        rec = fetch_mitre_cve_record(cid, http_get=http_get)
        records.append(rec)
        if rec["state"] == "REJECTED":
            findings.append({
                "severity": "low",
                "type": "rejected_cve_false_positive",
                "cve": rec["cve"],
                "detail": "MITRE CVE 5.0 state is REJECTED; prune from active server backlog.",
            })
        elif rec["cisa_ssvc_exploitation"] == "active" or rec["cvss_base_score"] >= 9.0:
            findings.append({
                "severity": "critical",
                "type": "critical_or_actively_exploited_cve",
                "cve": rec["cve"],
                "cvss_base_score": rec["cvss_base_score"],
                "cisa_ssvc_exploitation": rec["cisa_ssvc_exploitation"],
            })
        elif rec["cvss_base_score"] >= 7.0:
            findings.append({
                "severity": "high",
                "type": "high_severity_cve",
                "cve": rec["cve"],
                "cvss_base_score": rec["cvss_base_score"],
            })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    score = max(0, 100 - crit * 25 - high * 12)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.mitre_cve5_enrichment.v1",
        "cves_enriched": len(records),
        "critical_count": crit,
        "high_count": high,
        "score": score,
        "grade": grade,
        "records": records,
        "findings": findings,
    }
OSV_DEV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
_OSV_MAX_BYTES = 2 * 1024 * 1024
_OSV_MAX_BATCH = 100


def query_osv_dev_batch(
    packages: list[dict],
    *,
    http_post=None,
    timeout: int = 15,
) -> dict:
    """Query Google OSV.dev v1 querybatch API for Linux OS & app package CVEs (zero-key, SSRF-locked, 2 MiB)."""
    import json as _json

    batch = list(packages or [])[:_OSV_MAX_BATCH]
    queries = []
    for pkg in batch:
        name = str(pkg.get("name") or "").strip()
        eco = str(pkg.get("ecosystem") or "").strip()
        ver = str(pkg.get("version") or "").strip()
        if not name or not eco:
            continue
        q: dict = {"package": {"name": name, "ecosystem": eco}}
        if ver:
            q["version"] = ver
        queries.append(q)

    if not queries:
        return {"source_url": OSV_DEV_BATCH_URL, "queries": [], "results": []}

    payload = {"queries": queries}
    if http_post is not None:
        raw = http_post(OSV_DEV_BATCH_URL, payload)
        data = raw if isinstance(raw, dict) else _json.loads(raw)
    else:
        import httpx
        r = httpx.post(
            OSV_DEV_BATCH_URL,
            json=payload,
            timeout=timeout,
            headers={"Accept": "application/json", "User-Agent": "MMIT-OSVBatchAudit/1.0"},
            follow_redirects=False,
        )
        r.raise_for_status()
        body = r.content[: _OSV_MAX_BYTES + 1]
        if len(body) > _OSV_MAX_BYTES:
            raise ValueError("OSV.dev querybatch response exceeded 2 MiB safety limit")
        data = _json.loads(body.decode("utf-8"))

    return {
        "source_url": OSV_DEV_BATCH_URL,
        "queries": queries,
        "results": list(data.get("results") or []),
    }


def audit_server_packages_osv_batch(
    server_packages: list[dict],
    *,
    http_post=None,
) -> dict:
    """Audit server OS & application packages in bulk against live Google OSV.dev v1 vulnerability advisories."""
    resp = query_osv_dev_batch(server_packages, http_post=http_post)
    findings = []
    total_vulns = 0

    for pkg, res in zip(server_packages or [], resp["results"]):
        vulns = list((res or {}).get("vulns") or [])
        if not vulns:
            continue
        vuln_ids = [str(v.get("id") or "") for v in vulns if isinstance(v, dict) and v.get("id")]
        total_vulns += len(vuln_ids)
        sev = "critical" if len(vuln_ids) >= 5 else "high"
        findings.append({
            "severity": sev,
            "type": "osv_known_package_vulnerabilities",
            "host": str(pkg.get("host") or ""),
            "ecosystem": str(pkg.get("ecosystem") or ""),
            "package": str(pkg.get("name") or ""),
            "version": str(pkg.get("version") or ""),
            "vuln_count": len(vuln_ids),
            "sample_ids": vuln_ids[:5],
        })

    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    score = max(0, 100 - crit * 25 - high * 12)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.server.osv_batch_audit.v1",
        "packages_audited": len(resp["queries"]),
        "vulnerable_packages": len(findings),
        "total_vulnerabilities": total_vulns,
        "score": score,
        "grade": grade,
        "findings": findings,
    }

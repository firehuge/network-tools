"""Remediation policy per RMF system: which deadline rule ConMon, the GRC POA&M and the eMASS/OSCAL exports use.

  bod2604     CISA BOD 26-04 Table 1 for CVE findings (federal civilian agencies). Findings with no CVE use the
              system's fallback windows.
  fedramp2026 FedRAMP Consolidated Rules 2026, VDR-TFR-PVR: Potential Agency Impact (PAIN 2-5) x likely exploitable (LEV)
              x internet reachable (IRV), by certification class A-D. KEVs are never later than their BOD 26-04 date (VDR-TFR-KEV).
  legacy      The old fixed windows: Critical/High 30, Moderate 90, Low 180 days (pre-2026 FedRAMP ConMon).
  custom      Days per severity set on the system.
A finding's own milestone date always wins. Existing systems were set to 'legacy' at upgrade so no published date moved
without someone choosing; new systems start on 'bod2604'."""
from __future__ import annotations
import json, math, datetime as dt
from ..db import q, conn, now
from . import tenancy as ten

POLICIES = {"bod2604": "CISA BOD 26-04 (federal agencies)", "fedramp2026": "FedRAMP 2026 (cloud service providers)",
            "legacy": "Old fixed windows 30/90/180 (not current)", "custom": "Custom days per severity"}
LEGACY = {"Critical": 30, "High": 30, "Moderate": 90, "Low": 180}
# FedRAMP VDR-TFR-PVR timeframes in hours: class -> PAIN -> (LEV+IRV, LEV+NIRV, NLEV)
D = 24
FEDRAMP = {
    "A": {5: (4 * D, 8 * D, 32 * D), 4: (8 * D, 32 * D, 64 * D), 3: (32 * D, 64 * D, 192 * D), 2: (96 * D, 160 * D, 192 * D)},
    "B": {5: (4 * D, 8 * D, 32 * D), 4: (8 * D, 32 * D, 64 * D), 3: (32 * D, 64 * D, 192 * D), 2: (96 * D, 160 * D, 192 * D)},
    "C": {5: (2 * D, 4 * D, 16 * D), 4: (4 * D, 8 * D, 64 * D), 3: (16 * D, 32 * D, 128 * D), 2: (48 * D, 128 * D, 192 * D)},
    "D": {5: (12, 1 * D, 8 * D), 4: (2 * D, 8 * D, 32 * D), 3: (8 * D, 16 * D, 64 * D), 2: (24 * D, 96 * D, 192 * D)},
}
PAIN_FROM_SEV = {"Critical": 5, "High": 4, "Moderate": 3, "Low": 2}

def migrate():
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(grc_systems)")}
        if "remed_policy" not in have:
            c.execute("ALTER TABLE grc_systems ADD COLUMN remed_policy TEXT")
            c.execute("UPDATE grc_systems SET remed_policy='legacy'")   # keep published dates until someone picks a current policy
        for k, t in (("remed_custom", "TEXT"), ("fedramp_class", "TEXT"), ("remed_set_by", "TEXT"), ("remed_set_ts", "TEXT")):
            if k not in have: c.execute(f"ALTER TABLE grc_systems ADD COLUMN {k} {t}")
        fh = {r[1] for r in c.execute("PRAGMA table_info(findings)")}
        if "pain" not in fh: c.execute("ALTER TABLE findings ADD COLUMN pain INTEGER")   # optional FedRAMP Potential Agency Impact override

def bucket(sev):
    s = (sev or "").strip().lower()
    if s in ("critical", "cat i+", "very high"): return "Critical"
    if s in ("high", "cat i"): return "High"
    if s in ("medium", "moderate", "cat ii"): return "Moderate"
    return "Low"

def custom_days(sysrow):
    try: d = json.loads(sysrow.get("remed_custom") or "{}")
    except Exception: d = {}
    return {k: int(d.get(k) or LEGACY[k]) for k in LEGACY}

def _start(f):
    return ((f.get("first_seen") or f.get("ts") or now())[:10])

def _add(start, hours):
    return (dt.date.fromisoformat(start) + dt.timedelta(days=math.ceil(hours / 24))).isoformat()

def _human(hours):
    return f"{hours} hours" if hours < 24 else f"{hours // 24} day" + ("s" if hours // 24 != 1 else "")

def _inputs(f):
    a = ten.q_raw("SELECT public_exposed FROM assets WHERE id=?", (f.get("asset_id"),)) if f.get("asset_id") else []
    c = ten.q_raw("SELECT kev, kev_added, automatable, tech_impact FROM cves WHERE cve_id=?", (f.get("cve"),)) if f.get("cve") else []
    return (a[0] if a else {}), (c[0] if c else {})

def due(sysrow, f):
    """-> (due 'YYYY-MM-DD' or None for 'next upgrade', short reason). sysrow: grc_systems row (or None = legacy)."""
    if f.get("milestone"): return f["milestone"], "Milestone set on the finding"
    pol = (sysrow or {}).get("remed_policy") or "bod2604"
    sev = bucket(f.get("severity")); start = _start(f)
    fallback = custom_days(sysrow) if pol == "custom" else LEGACY
    if pol in ("bod2604", "fedramp2026"):
        a, c = _inputs(f)
        from . import bod2604
        bod = None
        if f.get("cve"):
            bod = bod2604.evaluate(a.get("public_exposed"), c.get("kev"), c.get("automatable"), c.get("tech_impact"), start, c.get("kev_added"))
        if pol == "bod2604":
            if bod: return bod["due"], bod["rule"]
            return _add(start, fallback[sev] * 24), f"No CVE, so BOD 26-04 does not set a date: {sev} {fallback[sev]} days (fallback)"
        cls = ((sysrow or {}).get("fedramp_class") or "B").upper()
        pain = int(f.get("pain") or PAIN_FROM_SEV[sev])
        if pain <= 1: return None, "FedRAMP PAIN-1: fix during routine operations"
        exposed = a.get("public_exposed"); lev = bool(c.get("kev")) or c.get("automatable") == "yes"
        irv = exposed != 0   # not set = treated as reachable (worst case)
        col = 2 if not lev else (0 if irv else 1)
        hours = FEDRAMP.get(cls, FEDRAMP["B"])[min(pain, 5)][col]
        d = _add(start, hours)
        why = f"FedRAMP 2026 class {cls}, PAIN-{pain}, " + ("not likely exploitable" if not lev else "likely exploitable + " + ("internet reachable" if irv else "not internet reachable")) + f": {_human(hours)}"
        if bod and c.get("kev") and bod["due"] and bod["due"] < d: return bod["due"], f"KEV: BOD 26-04 date is earlier ({bod['label']})"
        return d, why
    days = fallback[sev]
    return _add(start, days * 24), (f"Custom: {sev} {days} days" if pol == "custom" else f"Old fixed windows: {sev} {days} days")

def label(sysrow):
    return POLICIES.get((sysrow or {}).get("remed_policy") or "bod2604", POLICIES["bod2604"])

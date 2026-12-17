"""E-08 pure logic for the CMMC / NIST SP 800-171 Rev 2 program: objective roll-up, SPRS score (the DoD methodology weights already in conmon),
POA&M eligibility for Level 2 conditional status, and objective-catalog import. No web, no AI. Program rules come from data/cmmc_rules.json (versioned, with source links)."""
from __future__ import annotations
import csv, datetime as dt, io, json, os, re

_D = os.path.join(os.path.dirname(__file__), "..", "p4", "data")
RULES = json.load(open(os.path.join(_D, "cmmc_rules.json")))
REQS = json.load(open(os.path.join(_D, "sprs_800171r2.json")))
BYID = {r["id"]: r for r in REQS}
RESULTS = ("Met", "N/A", "Not met")      # alphabetical is not meaningful for a result scale; the form shows them in this order
METHODS = ("Examine", "Interview", "Test")
LEVELS = sorted(RULES["levels"])

def scope(level):
    """Requirement ids in scope for a level, in 800-171 order."""
    r = RULES["levels"][level]["reqs"]
    return [x["id"] for x in REQS] if r == "all" else [i for i in RULES[r] if i in BYID]

def rollup(objs, partial=()):
    """objs: {req_id: [result, ...]} -> {req_id: 'met'|'not'|'na'|'partial'}. A requirement is Met only when every objective is Met or N/A;
    all N/A is N/A; an unassessed ('') or Not-met objective makes it not met. 'partial' (3 points) only where the methodology allows it (weight S/F)."""
    out = {}
    for rid, rs in objs.items():
        if rs and all(x == "N/A" for x in rs): out[rid] = "na"
        elif rs and all(x in ("Met", "N/A") for x in rs): out[rid] = "met"
        elif rid in partial and BYID.get(rid, {}).get("w") in ("S", "F"): out[rid] = "partial"
        else: out[rid] = "not"
    return out

def score(answers, has_ssp=True):
    from ..p4 import conmon
    return conmon.sprs_score(answers, has_ssp)

def poam(level, sc, ded, answers):
    """Level 2 conditional-status check (32 CFR 170.21). -> {'status', 'items': [{id, pts, allowed, why}], 'reasons': [...]}.
    Final = nothing deducted. Conditional = score >= min and every unmet requirement may be on a POA&M. Level 1 allows none."""
    p = RULES["poam"]; items = []; reasons = []
    if level == "L1 Self" or not RULES["levels"][level]["poam"]:
        n = [r for r in scope(level) if answers.get(r) not in ("met", "na")]
        return {"status": "Final" if not n else "Not eligible", "items": [{"id": i, "pts": None, "allowed": False, "why": "Level 1 allows no POA&M"} for i in n],
                "reasons": [] if not n else [f"{len(n)} Level 1 requirement(s) not met; no POA&M at Level 1"]}
    if sc is None: return {"status": "Not eligible", "items": [], "reasons": ["No SSP (3.12.4): no score and no POA&M"]}
    for d in ded:
        rid = d["id"]; w = BYID.get(rid, {}).get("w"); a = answers.get(rid)
        if rid in p["never"]: ok, why = False, "may never be on a POA&M"
        elif rid in p["exceptions"]: ok, why = a == "partial", p["exceptions"][rid]
        else: ok, why = (str(w) == str(p["max_weight"])), f"worth {w} point(s); only {p['max_weight']}-point requirements may be on a POA&M"
        items.append({"id": rid, "pts": d["pts"], "allowed": bool(ok), "why": ("allowed: " if ok else "not allowed: ") + why})
    if not items: return {"status": "Final", "items": [], "reasons": []}
    if sc < p["min_score"]: reasons.append(f"score {sc} is below {p['min_score']} of 110")
    bad = [i["id"] for i in items if not i["allowed"]]
    if bad: reasons.append("requirements not allowed on a POA&M: " + ", ".join(sorted(bad, key=lambda x: [int(y) for y in x.split(".")])))
    return {"status": "Not eligible" if reasons else "Conditional", "items": items, "reasons": reasons}

def closeout_due(status_date, days=None):
    d = dt.date.fromisoformat(status_date[:10]) + dt.timedelta(days=days or RULES["poam"]["closeout_days"]); return d.isoformat()

def parse_catalog(text):
    """Objective catalog import: CSV (objective,text,method) or JSON list of {objective,text,method}. objective looks like 3.1.1[a]. NIST SP 800-171A is
    public, but it is imported, not bundled. -> (rows, errors) with rows sorted by requirement then objective."""
    rows, errs = [], []
    try:
        data = json.loads(text) if text.lstrip()[:1] in "[{" else list(csv.DictReader(io.StringIO(text)))
        if isinstance(data, dict): data = data.get("objectives", [])
    except Exception as e: return [], [f"unreadable: {e}"]
    seen = set()
    for i, r in enumerate(data, 1):
        o = str((r.get("objective") or r.get("id") or "")).strip(); m = re.fullmatch(r"(3\.\d+\.\d+)(\[[a-z0-9.]+\])?", o)
        if not m or m.group(1) not in BYID: errs.append(f"row {i}: '{o}' is not a 800-171 Rev 2 objective id"); continue
        if o in seen: errs.append(f"row {i}: '{o}' repeated"); continue
        seen.add(o); meth = (r.get("method") or "").strip().title()
        rows.append({"req_id": m.group(1), "objective": o, "text": str(r.get("text") or "")[:600], "method": meth if meth in METHODS else ""})
    key = lambda x: ([int(y) for y in x["req_id"].split(".")], x["objective"])
    return sorted(rows, key=key), errs

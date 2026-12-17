"""E-11 supply-chain rules (BETA): pure, deterministic functions. No database, no network.
The procure-to-pay core (requests, approval chain, POs) belongs to the Finance module; it calls screen_lines() and adds the returned extra approval steps.
Rules are data (app/p4/data/supply_rules.json) with source links; lists the customer maintains (FASCSA orders, designated countries) are imported, never bundled."""
import datetime as dt, json, os, re

RULES = json.load(open(os.path.join(os.path.dirname(os.path.dirname(__file__)), "p4", "data", "supply_rules.json"), encoding="utf-8"))
QUESTIONS = RULES["questions"]; QBY = {q["id"]: q for q in QUESTIONS}
SUFFIX = r"\b(inc|incorporated|llc|ltd|limited|corp|corporation|co|company|gmbh|sa|plc|jsc|pjsc|oao|ooo)\b"
CATEGORIES = ("Hardware", "Other", "SaaS/Cloud", "Services", "Software")
REVIEW_CATS = ("SaaS/Cloud", "Software")   # plus Hardware that is networked
ANSWERS = ("yes", "no", "unknown", "na")

def norm(n): return " ".join(re.sub(SUFFIX + r"|[^a-z0-9]+", " ", (n or "").lower()).split())

def _run(small, big):
    k = len(small)
    return k > 0 and any(big[i:i + k] == small for i in range(len(big) - k + 1))

def match_prohibited(name, entries):
    """entries: rows with id, name, name_norm, alias_norms (JSON list), clause, scope. -> [{id, name, clause, how}] sorted by name.
    exact = same normalized name or alias; contains = the alias words appear in order inside the name; close = 85 percent word overlap on 2+ words."""
    n = norm(name); toks = n.split(); out = []
    if not n: return out
    for e in entries:
        for cand in [e["name_norm"]] + json.loads(e.get("alias_norms") or "[]"):
            ct = cand.split()
            if cand == n: how = "exact"
            elif len(cand) >= 4 and _run(ct, toks): how = "contains"
            elif len(toks) >= 2 and len(ct) >= 2 and len(set(toks) & set(ct)) / len(set(toks) | set(ct)) >= 0.85: how = "close"
            else: continue
            out.append({"id": e["id"], "name": e["name"], "clause": e["clause"], "how": how}); break
    return sorted(out, key=lambda h: (h["name"].lower(), h["clause"]))

def rating(answers, flags=None, today=None):
    """answers: {question_id: yes|no|unknown|na}. flags: {prohibited, csl_hit, fedramp_flag}. -> {score 0-100, rating Low|Medium|High, reasons[]}.
    High: any critical question not answered yes, a prohibited-source match, or score under 60. Medium: score under 85 or a screening or FedRAMP flag."""
    flags = flags or {}; got = tot = 0; reasons = []; crit = False
    for q in QUESTIONS:
        a = answers.get(q["id"], "unknown")
        if a == "na": continue
        tot += q["weight"]; got += q["weight"] if a == "yes" else 0
        if a != "yes" and q["critical"]: crit = True; reasons.append(f"Critical question not answered yes: {q['text']}")
    score = round(100 * got / tot) if tot else 0
    r = "Low"
    if score < 85: r = "Medium"
    if score < 60 or crit: r = "High"
    if flags.get("prohibited"): r = "High"; reasons.append("Matches the prohibited-source list")
    if flags.get("csl_hit") and r == "Low": r = "Medium"
    if flags.get("fedramp_flag") and r == "Low": r = "Medium"
    if flags.get("csl_hit"): reasons.append("Possible match on the Consolidated Screening List")
    if flags.get("fedramp_flag"): reasons.append("Holds CUI without a FedRAMP Moderate authorization or equivalence evidence")
    if score < 85 and not crit: reasons.append(f"Questionnaire score {score}")
    return {"score": score, "rating": r, "reasons": reasons}

def _norm_country(c): return " ".join(re.sub(r"[^a-z0-9]+", " ", (c or "").lower()).split())
US = ("us", "usa", "united states", "united states of america")

def screen_lines(lines, ctx):
    """lines: [{manufacturer, vendor, country, category, networked}]. ctx: {charge_type, taa_required, taa (set of normalized designated countries or None when no list is loaded),
    export_flag, prohibited (rows), waivers [{name_norm, rule, expires}] (approved only), vendors {name_norm: {csl_hit, fedramp_flag, rating, review_ts, holds_cui}}, today}.
    -> {status: Pass|Review|Flagged|Waived, findings: [...], steps: sorted extra approval groups}. A prohibited hit or a non-designated country is Flagged and adds a Contracts step."""
    today = ctx.get("today") or dt.date.today(); out = []; waived = set()
    def wv(name, rule):
        n = norm(name)
        return any(w["rule"] == rule and w["name_norm"] == n and (not w.get("expires") or w["expires"] >= today.isoformat()) for w in ctx.get("waivers") or [])
    def add(i, rule, sev, detail, step, clause="", name=""):
        f = {"line": i, "rule": rule, "severity": sev, "detail": detail, "step": step, "clause": clause}
        if sev == "Flagged" and name and wv(name, rule): f["severity"] = "Waived"; f["step"] = ""
        out.append(f)
    for i, ln in enumerate(lines, 1):
        man, ven = (ln.get("manufacturer") or "").strip(), (ln.get("vendor") or "").strip(); cat = ln.get("category") or "Other"
        for who in sorted({x for x in (man, ven) if x}):
            for h in match_prohibited(who, ctx.get("prohibited") or []):
                add(i, "PROHIBITED", "Flagged", f"{who} matches {h['name']} ({h['how']}), FAR {h['clause']}", "Contracts", h["clause"], who)
        if ctx.get("taa_required") and ctx.get("charge_type") == "Direct" and cat in ("Hardware", "Software", "Other"):
            c = _norm_country(ln.get("country")); taa = ctx.get("taa")
            if taa is None: add(i, "TAA", "Review", "TAA applies but no designated-country list is loaded", "Contracts", "52.225-5")
            elif not c: add(i, "TAA", "Review", "TAA applies and the country of origin is missing", "Contracts", "52.225-5")
            elif c not in US and c not in taa: add(i, "TAA", "Flagged", f"Country of origin {ln.get('country')} is not a designated country", "Contracts", "52.225-5", man or ven)
        v = (ctx.get("vendors") or {}).get(norm(ven)) or {}
        if v.get("csl_hit"): add(i, "SCREEN", "Review", f"{ven} has a possible Consolidated Screening List match", "FSO")
        if v.get("holds_cui") and v.get("fedramp_flag"): add(i, "FEDRAMP", "Flagged", f"{ven} holds CUI without FedRAMP Moderate or equivalence evidence", "ISSO", "DFARS 252.204-7012")
        if cat in REVIEW_CATS or (cat == "Hardware" and ln.get("networked")):
            old = v.get("review_ts") and (today - dt.date.fromisoformat(v["review_ts"][:10])).days > RULES["review_valid_days"]
            if not v.get("rating") or old: add(i, "REVIEW", "Review", f"No current vendor security review for {ven or 'this vendor'}", "ISSO")
            elif v["rating"] == "High": add(i, "REVIEW", "Review", f"Vendor security review rating is High for {ven}", "ISSO")
    if ctx.get("export_flag"): out.append({"line": 0, "rule": "EXPORT", "severity": "Review", "detail": "Export-flagged purchase needs FSO review", "step": "FSO", "clause": ""})
    sev = {f["severity"] for f in out}
    status = "Flagged" if "Flagged" in sev else "Review" if "Review" in sev else "Waived" if "Waived" in sev else "Pass"
    return {"status": status, "findings": sorted(out, key=lambda f: (f["line"], f["rule"], f["detail"])), "steps": sorted({f["step"] for f in out if f["step"]})}

def parse_sbom(raw):
    """CycloneDX or SPDX JSON -> {format, product, components: [(name, supplier)]} or None when not recognised."""
    try: d = json.loads(raw)
    except Exception: return None
    if not isinstance(d, dict): return None
    if d.get("bomFormat") == "CycloneDX":
        comps = [(str(c.get("name") or ""), str((c.get("supplier") or {}).get("name") or c.get("publisher") or "")) for c in d.get("components") or [] if isinstance(c, dict)]
        meta = ((d.get("metadata") or {}).get("component") or {}).get("name") or ""
        return {"format": "CycloneDX " + str(d.get("specVersion") or ""), "product": str(meta), "components": comps}
    if str(d.get("spdxVersion") or "").startswith("SPDX"):
        comps = [(str(p.get("name") or ""), re.sub(r"^(Organization|Person):\s*", "", str(p.get("supplier") or ""))) for p in d.get("packages") or [] if isinstance(p, dict)]
        return {"format": str(d["spdxVersion"]), "product": str(d.get("name") or ""), "components": comps}
    return None

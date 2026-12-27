"""E-08 evidence hooks: network rule results (B-10 probes, B-64 deterministic proposals, their e-signed sign-offs) in the shared evidence store, linked to
800-171 requirements through the NIST crosswalk, give a *suggestion* for the objectives of each requirement. A suggestion never sets a result; a person confirms.
Supports = the linked rules of the system's assets are signed pass; Contradicts = any linked rule is signed fail; Pending review = proposals or unsigned results only."""
from __future__ import annotations
import json, os, re

_D = os.path.join(os.path.dirname(__file__), "..", "p4", "data")
CW = json.load(open(os.path.join(_D, "cmmc_crosswalk.json")))["map"]

def reqs_for(nist):
    """'SC-7(5);SC-13' -> {'3.13.6', '3.13.11'}. Exact id first, else the base control."""
    out = set()
    for n in re.split(r"[;,]\s*", nist or ""):
        n = n.strip().upper()
        if not n: continue
        out |= set(CW.get(n) or CW.get(re.sub(r"\(.*", "", n)) or [])
    return out

def rule_map():
    """{req_id: sorted rule ids} from the network rule inventory."""
    rules = json.load(open(os.path.join(_D, "network_manual_rules.json"))); out = {}
    for r in rules:
        for rid in reqs_for(r.get("nist")): out.setdefault(rid, set()).add(r["rule_id"])
    return {k: sorted(v) for k, v in out.items()}

def suggest(system_id, q, effective):
    """-> {req_id: {'state', 'ids', 'note'}} for requirements that have linked evidence in this system. q and effective are passed in (no web import here)."""
    rm = rule_map(); assets = [r["asset_id"] for r in q("SELECT asset_id FROM grc_sys_assets WHERE system_id=?", (system_id,))]
    if not assets: return {}
    rows = q("SELECT * FROM linux_evid_results WHERE domain='network' AND asset_id IN (SELECT CAST(value AS INTEGER) FROM json_each(?)) ORDER BY id", (json.dumps([int(a) for a in assets]),))
    latest = {(r["asset_id"], r["rule"]): r for r in rows}; out = {}
    for rid, rules in rm.items():
        sel = [r for (a, rule), r in latest.items() if rule in rules]
        if not sel: continue
        c = {"pass": 0, "fail": 0, "proposed_pass": 0, "proposed_fail": 0, "review": 0, "na": 0}
        for r in sel:
            e = effective(r)
            if r.get("signoff_by") and e in ("pass", "fail", "na"): c[e] += 1
            elif r.get("proposed_verdict") in ("pass", "fail"): c["proposed_" + r["proposed_verdict"]] += 1
            elif e in ("pass", "fail", "na"): c[e] += 1   # a deterministic or probe result that counts without a sign-off (existing rule)
            else: c["review"] += 1
        state = "Contradicts" if c["fail"] else "Supports" if c["pass"] and not (c["proposed_fail"] or c["proposed_pass"] or c["review"]) else "Pending review"
        note = ", ".join(f"{v} {k.replace('_', ' ')}" for k, v in c.items() if v) + f" across {len(sel)} rule result(s)"
        out[rid] = {"state": state, "ids": sorted(r["id"] for r in sel), "note": note}
    return out

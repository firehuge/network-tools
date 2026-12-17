"""B-64 Windows: store evidence records as e-sign proposals in the shared evidence table (linux_evid_results + linux_evid_items) under the domain 'windows' (/windows-evidence).

Imported on demand (it needs the database); the parsers and controls never import it. Same model as the Linux side (app/compliance/linuxcfg/store.py): one row per asset, benchmark
profile and control. The row verdict is 'review' (needs a person) with the proposed verdict pre-filled in the reason and in proposed_verdict / proposed_by. Nothing counts until a person
signs through le.signoff; 'rule:' accounts and the proposer cannot sign. An 'error' record (input unreadable or incomplete) is stored as review with an 'error/insufficient, not scored'
reason, never a pass. Identical evidence (same cited lines, verdict and reason) keeps its sign-off; any change returns the row to review."""
from __future__ import annotations
import hashlib, json
from ...db import q, ex, now
from .. import linux_evidence as le
from .core import PACK, excerpt, dumps

PLAN_PREFIX = "B64W"
DOMAIN = "windows"
STIG_PROFILES = ("stig", "stig_fw", "stig_av")

def _sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()

def ensure_columns():
    cols = {r["name"] for r in q("PRAGMA table_info(linux_evid_results)")}
    for c, ddl in (("domain", "TEXT DEFAULT 'linux'"), ("proposed_verdict", "TEXT"), ("proposed_by", "TEXT")):
        if c not in cols: ex(f"ALTER TABLE linux_evid_results ADD COLUMN {c} {ddl}")

def row_key(rec): return rec["control"] if rec["profile"] == "stig" else f"{rec['control']}@{rec['profile']}"

def manifest_of(rec):
    """Stable across re-pulls whose relevant lines did not change: the cited lines, the verdict and the reason (not the whole input hash)."""
    body = "\n".join(f"{c['file']}:{c['line']}:{c['text']}" for c in rec["citations"])
    return _sha(f"{rec['control']}|{rec['profile']}|{rec['verdict']}|{rec['reason']}|{body}")

def vuln_ids(rec):
    if rec["profile"] not in STIG_PROFILES: return []
    return sorted({v for s in (rec["benchmarks"].get("stig") or []) for v in s.get("vuln_ids", [])})

def store_record(asset_id, rec, job_id=None):
    """Insert (or skip when unchanged) one row. Returns the row id."""
    ensure_columns()
    key = row_key(rec); man = manifest_of(rec)
    last = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND domain=? AND plan_id LIKE ? ORDER BY id DESC LIMIT 1", (asset_id, key, DOMAIN, PLAN_PREFIX + "%"), one=True)
    if last and last["manifest_sha"] == man: return last["id"]
    prop = rec["signoff"]["proposed_verdict"]
    word = {"pass": "Passed", "fail": "Failed", "na": "Not applicable"}
    why = (f"Suggested: {word[prop]} (by the automatic check; a person must sign it off): " if prop else "Needs your sign-off: " if rec["verdict"] == "review" else "Could not be checked (input missing or unreadable; not scored): ") + rec["reason"] + (" Note: " + rec["platform_note"] if rec.get("platform_note") else "")
    plan = f"{PLAN_PREFIX}-{rec['profile']}"
    sev = {"high": "High", "low": "Low"}.get(((rec["benchmarks"].get("stig") or [{}])[0].get("severity") or ["medium"])[0], "Medium")
    rid = ex("INSERT INTO linux_evid_results(asset_id,job_id,rule,plan_id,bucket,verdict,reason,ctrl_ids,fw_id,title,severity,ts,proposed_verdict,proposed_by,domain) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (asset_id, job_id, key, plan, "manual", "review", why[:900], json.dumps(vuln_ids(rec)), None, (rec["benchmarks"].get("title") or rec["control"]) + f" [{rec['profile_label']}]", sev, now(), prop, rec["signoff"]["proposed_by"], DOMAIN))
    outs = {"config-excerpt": (0, excerpt(rec), f"cited lines of the {rec['source_kind']} input, sha256 {rec['artifact']['sha256']}"),
            "b64-record": (0, dumps(rec), f"Windows deterministic result ({PACK})")}
    le.save_items(rid, asset_id, job_id, "b64w-" + key.replace("@", "-"), outs)
    ex("UPDATE linux_evid_results SET manifest_sha=? WHERE id=?", (man, rid))
    prev = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND domain=? AND id<? AND signoff_by IS NOT NULL AND manifest_sha=? ORDER BY id DESC LIMIT 1", (asset_id, key, DOMAIN, rid, man), one=True)
    if prev: ex("UPDATE linux_evid_results SET signoff_by=?,signoff_ts=?,signoff_verdict=?,signoff_note=? WHERE id=?", (prev["signoff_by"], prev["signoff_ts"], prev["signoff_verdict"], "carried forward (identical evidence): " + (prev["signoff_note"] or ""), rid))
    return rid

def store_records(asset_id, records, job_id=None):
    return [store_record(asset_id, r, job_id) for r in records]

def signoff(rid, who, verdict, note):
    """A person's e-sign. The rule account that proposed the result (and any 'rule:' identity) cannot sign."""
    if not who or str(who).startswith("rule:") or who in ("linux-evidence", "windows-evidence"): raise ValueError("a named person must sign; a rule cannot sign its own proposal")
    r = q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True)
    if not r: raise ValueError("no such result")
    if (r.get("domain") or "linux") != DOMAIN: raise ValueError("not a Windows evidence result")
    if r.get("proposed_by") and r["proposed_by"] == who: raise ValueError("the proposer cannot sign")
    return le.signoff(rid, who, verdict, note)

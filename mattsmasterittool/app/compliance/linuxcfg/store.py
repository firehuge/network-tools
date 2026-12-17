"""B-64 Linux: store evidence records as e-sign proposals in the shared Linux evidence table (linux_evid_results + linux_evid_items).

Imported on demand (it needs the database); the parsers and controls never import it. Each record becomes ONE row per asset, benchmark profile and control:
  verdict   'review' (needs a person) with the proposed verdict pre-filled in the reason ("Proposed PASS (rule:b64-linux-1, sign to confirm): ...") and, when the table
            has the columns (B-64 core), proposed_verdict / proposed_by. Nothing counts until a person signs off through le.signoff; 'rule:' accounts cannot sign.
  error     (input unreadable) is stored as 'review' with an 'error/insufficient, not scored' reason, never a pass.
  items     the cited lines (config-excerpt) and the full JSON record (b64-record), each with its own SHA-256 and the input's SHA-256 in the command column.
Identical evidence (same cited lines, verdict and reason) keeps its sign-off; any change returns the row to review."""
from __future__ import annotations
import hashlib, json
from ...db import q, ex, now
from .. import linux_evidence as le
from .core import PACK, excerpt, dumps

PLAN_PREFIX = "B64L"

def _sha(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()

def ensure_columns():
    cols = {r["name"] for r in q("PRAGMA table_info(linux_evid_results)")}
    for c in ("proposed_verdict", "proposed_by"):
        if c not in cols: ex(f"ALTER TABLE linux_evid_results ADD COLUMN {c} TEXT")

def row_key(rec): return rec["control"] if rec["profile"] == "stig" else f"{rec['control']}@{rec['profile']}"

def manifest_of(rec):
    """Stable across re-pulls whose relevant lines did not change: the cited lines, the verdict and the reason (not the whole input hash)."""
    body = "\n".join(f"{c['file']}:{c['line']}:{c['text']}" for c in rec["citations"])
    return _sha(f"{rec['control']}|{rec['profile']}|{rec['verdict']}|{rec['reason']}|{body}")

def store_record(asset_id, rec, job_id=None):
    """Insert (or skip when unchanged) one row. Returns the row id."""
    ensure_columns()
    key = row_key(rec); man = manifest_of(rec)
    last = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND plan_id LIKE ? ORDER BY id DESC LIMIT 1", (asset_id, key, PLAN_PREFIX + "%"), one=True)
    if last and last["manifest_sha"] == man: return last["id"]
    prop = rec["signoff"]["proposed_verdict"]
    why = (f"Proposed {prop.upper()} ({rec['signoff']['proposed_by']}, sign to confirm): " if prop else "Needs review: " if rec["verdict"] == "review" else "error/insufficient, not scored: ") + rec["reason"]
    bm = rec["benchmarks"]; ids = [bm["stig"]["vuln_id"]] if (rec["profile"] == "stig" and bm.get("stig") and bm["stig"].get("vuln_id")) else []
    plan = f"{PLAN_PREFIX}-{rec['profile']}"
    rid = ex("INSERT INTO linux_evid_results(asset_id,job_id,rule,plan_id,bucket,verdict,reason,ctrl_ids,fw_id,title,severity,ts,proposed_verdict,proposed_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (asset_id, job_id, key, plan, "manual", "review", why[:900], json.dumps(ids), None, (bm.get("title") or rec["control"]) + f" [{rec['profile_label']}]", "Medium", now(), prop, rec["signoff"]["proposed_by"]))
    outs = {"config-excerpt": (0, excerpt(rec), f"cited lines of the {rec['source_kind']} input, sha256 {rec['artifact']['sha256']}"),
            "b64-record": (0, dumps(rec), f"Linux deterministic result ({PACK})")}
    le.save_items(rid, asset_id, job_id, "b64l-" + key.replace("@", "-"), outs)
    ex("UPDATE linux_evid_results SET manifest_sha=? WHERE id=?", (man, rid))
    prev = q("SELECT * FROM linux_evid_results WHERE asset_id=? AND rule=? AND id<? AND signoff_by IS NOT NULL AND manifest_sha=? ORDER BY id DESC LIMIT 1", (asset_id, key, rid, man), one=True)
    if prev: ex("UPDATE linux_evid_results SET signoff_by=?,signoff_ts=?,signoff_verdict=?,signoff_note=? WHERE id=?", (prev["signoff_by"], prev["signoff_ts"], prev["signoff_verdict"], "carried forward (identical evidence): " + (prev["signoff_note"] or ""), rid))
    return rid

def store_records(asset_id, records, job_id=None):
    return [store_record(asset_id, r, job_id) for r in records]

def signoff(rid, who, verdict, note):
    """A person's e-sign. The rule account that proposed the result (and any 'rule:' identity) cannot sign."""
    if not who or str(who).startswith("rule:") or who == "linux-evidence": raise ValueError("a named person must sign; a rule cannot sign its own proposal")
    r = q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True)
    if not r: raise ValueError("no such result")
    if r.get("proposed_by") and r["proposed_by"] == who: raise ValueError("the proposer cannot sign")
    return le.signoff(rid, who, verdict, note)

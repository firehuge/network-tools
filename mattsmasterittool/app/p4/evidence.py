"""Evidence custody v2 (B-09) on the shared evidence store (linux_evid_results / linux_evid_items, both domains).

Every artifact (one linux_evid_items row) gets provenance columns, an append-only custody chain in evidence_events (hash = sha256(prev | id | ts | who |
kind | canonical detail); the first prev is 64 zeros) and a main audit row per event, which the hourly signed audit head anchors. A new collection for the
same asset, rule and op supersedes the old artifact (the old file stays). Freshness comes from the artifact's age against max_age_days (by severity:
settings evidence_max_age_days_high|medium|low, defaults 30/90/180, or a per-control override). Sign-off on the shared route is e-signed (approvals kind
"evidsign"), keeps separation of duties against whoever requested an AI proposal, and expires after the control's max age."""
from __future__ import annotations
import os, re, json, hashlib, datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import RedirectResponse, PlainTextResponse, Response
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..compliance import linux_evidence as le

router = APIRouter()
ZERO = "0" * 64
KINDS = ("ai_input", "created", "exported", "hold_off", "hold_on", "packaged", "purged", "superseded", "verify_failed", "verify_ok", "viewed")
SCHEMA = """
CREATE TABLE IF NOT EXISTS evidence_events(id INTEGER PRIMARY KEY, artifact_id INTEGER NOT NULL, ts TEXT NOT NULL, who TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('ai_input','created','exported','hold_off','hold_on','packaged','purged','superseded','verify_failed','verify_ok','viewed')),
  detail TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_evev_art ON evidence_events(artifact_id, id);
CREATE TRIGGER IF NOT EXISTS trg_evev_no_update BEFORE UPDATE ON evidence_events BEGIN SELECT RAISE(ABORT,'evidence events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS trg_evev_no_delete BEFORE DELETE ON evidence_events BEGIN SELECT RAISE(ABORT,'evidence events are append-only'); END;
CREATE TABLE IF NOT EXISTS control_evidence_policy(framework_key TEXT NOT NULL, ctrl_id TEXT NOT NULL, max_age_days INTEGER, required_kinds TEXT, set_by TEXT, set_ts TEXT,
  PRIMARY KEY(framework_key, ctrl_id));
CREATE TABLE IF NOT EXISTS control_eval(id INTEGER PRIMARY KEY, result_id INTEGER, asset_id INTEGER, framework_key TEXT, ctrl_id TEXT, ts TEXT,
  method TEXT CHECK(method IN ('rule','ai','attest')), rule_id TEXT, rule_ver TEXT, inputs TEXT,
  result TEXT CHECK(result IN ('pass','fail','na','insufficient','needs_evidence')), reasoning TEXT,
  state TEXT CHECK(state IN ('final','proposed','rejected','superseded')), proposed_by TEXT, requested_by TEXT, decided_by TEXT, decided_ts TEXT,
  esign_id INTEGER, expires TEXT, ai_run_id INTEGER, tenant_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_ceval ON control_eval(asset_id, framework_key, ctrl_id, ts);
CREATE INDEX IF NOT EXISTS ix_ceval_res ON control_eval(result_id, state);
"""
ITEM_COLS = (("collected_end", "TEXT"), ("collected_start", "TEXT"), ("collector", "TEXT"), ("derivation", "TEXT"), ("head_event_hash", "TEXT"), ("hold_reason", "TEXT"),
             ("legal_hold", "INTEGER DEFAULT 0"), ("max_age_days", "INTEGER"), ("mime", "TEXT"), ("mmit_version", "TEXT"), ("op_id", "TEXT"), ("parent_id", "INTEGER"),
             ("redaction_ver", "INTEGER"), ("superseded_by", "INTEGER"), ("target_label", "TEXT"), ("tenant_id", "INTEGER"))
RESULT_COLS = (("signoff_esign_id", "INTEGER"), ("signoff_expires", "TEXT"), ("signoff_state", "TEXT"))
REDACTION_VER = 1
SEV_DEFAULT = {"high": 30, "medium": 90, "low": 180}
READ = ("Admin", "Auditor", "ISSO", "Network", "Server")

def migrate():
    with conn() as c:
        for tbl, cols in (("linux_evid_items", ITEM_COLS), ("linux_evid_results", RESULT_COLS)):
            have = {r[1] for r in c.execute(f"PRAGMA table_info({tbl})")}
            for col, typ in cols:
                if col not in have: c.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {typ}")
        c.execute("CREATE INDEX IF NOT EXISTS ix_levi_sup ON linux_evid_items(superseded_by)")

def setting(k, d=""): return (q("SELECT v FROM settings WHERE k=?", (k,), one=True) or {}).get("v") or d
def utcnow(): return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
def canon(d): return json.dumps(d, sort_keys=True, separators=(",", ":"), default=str)
def chash(prev, aid, ts, who, kind, detail): return hashlib.sha256(f"{prev}|{aid}|{ts}|{who}|{kind}|{canon(detail or {})}".encode()).hexdigest()

# ---------------- custody chain ----------------
def event(aid, who, kind, detail=None, extra=""):
    """Append one custody event for artifact aid and a matching main audit row. Returns the event hash."""
    if kind not in KINDS: raise ValueError(kind)
    prev = (q("SELECT hash FROM evidence_events WHERE artifact_id=? ORDER BY id DESC LIMIT 1", (aid,), one=True) or {}).get("hash") or ZERO
    ts = utcnow(); h = chash(prev, aid, ts, who, kind, detail)
    ex("INSERT INTO evidence_events(artifact_id,ts,who,kind,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?)", (aid, ts, who, kind, canon(detail or {}), prev, h))
    ex("UPDATE linux_evid_items SET head_event_hash=? WHERE id=?", (h, aid))
    sha = (q("SELECT sha256 FROM linux_evid_items WHERE id=?", (aid,), one=True) or {}).get("sha256") or ""
    ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), who, f"evidence: {kind} artifact={aid}{extra} sha={sha[:12]} event={h[:12]}"))
    return h

def _file_sha(path):
    try:
        with open(path, "rb") as f: return hashlib.sha256(f.read()).hexdigest()
    except OSError: return None

def verify_chain(aid, events=None):
    """Recompute the artifact's chain and file hash. Returns dict(ok, events, at_event, reason)."""
    it = q("SELECT * FROM linux_evid_items WHERE id=?", (aid,), one=True)
    if not it: return dict(ok=False, events=0, at_event=None, reason="no such artifact")
    evs = events if events is not None else q("SELECT * FROM evidence_events WHERE artifact_id=? ORDER BY id", (aid,))
    prev = ZERO
    for e in evs:
        try: det = json.loads(e["detail"] or "{}")
        except ValueError: return dict(ok=False, events=len(evs), at_event=e["id"], reason="event detail is not valid JSON")
        if e["prev_hash"] != prev or chash(prev, aid, e["ts"], e["who"], e["kind"], det) != e["hash"]:
            return dict(ok=False, events=len(evs), at_event=e["id"], reason=f"custody event {e['id']} ({e['kind']}) does not match its hash")
        prev = e["hash"]
    if evs and it.get("head_event_hash") and it["head_event_hash"] != prev: return dict(ok=False, events=len(evs), at_event=evs[-1]["id"], reason="head hash differs from the last event")
    purged = any(e["kind"] == "purged" for e in evs)
    if not purged and _file_sha(it["path"]) != it["sha256"]: return dict(ok=False, events=len(evs), at_event=None, reason="file on disk differs from the stored SHA-256 (or is missing)")
    return dict(ok=True, events=len(evs), at_event=None, reason="purged (tombstone)" if purged else "chain and file hash match")

# ---------------- policy and freshness ----------------
def framework_key(r):
    if r.get("fw_id"): return (q("SELECT key FROM frameworks WHERE id=?", (r["fw_id"],), one=True) or {}).get("key") or ""
    return {"network": "network-stig", "windows": "windows"}.get(r.get("domain") or "linux", "linux")

def max_age(severity, fk="", cid=""):
    o = q("SELECT max_age_days FROM control_evidence_policy WHERE framework_key=? AND ctrl_id=?", (fk, cid), one=True) if fk and cid else None
    if o and o.get("max_age_days"): return int(o["max_age_days"])
    s = (severity or "medium").lower(); s = s if s in SEV_DEFAULT else "medium"
    try: return max(1, int(setting(f"evidence_max_age_days_{s}", str(SEV_DEFAULT[s]))))
    except ValueError: return SEV_DEFAULT[s]

def _parse(ts):
    if not ts: return None
    try:
        if ts.endswith("Z"): return dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        return dt.datetime.strptime(ts[:19], "%Y-%m-%d %H:%M:%S").astimezone(dt.timezone.utc)
    except ValueError: return None

def freshness(it, today=None):
    """fresh | due (14 days or less left) | stale, from collected_end (UTC) or the stored timestamp."""
    t = _parse(it.get("collected_end")) or _parse(it.get("ts"))
    if not t: return "stale"
    left = (it.get("max_age_days") or SEV_DEFAULT["medium"]) - ((today or dt.datetime.now(dt.timezone.utc)) - t).total_seconds() / 86400
    return "stale" if left <= 0 else "due" if left <= 14 else "fresh"

def worst(states):
    order = ("none", "stale", "due", "fresh")
    return min(states, key=order.index) if states else "none"

# ---------------- creation hook (called by linux_evidence.save_items) ----------------
import contextvars, contextlib
_COLLECTOR = contextvars.ContextVar("evidence_collector", default=None)

@contextlib.contextmanager
def collecting(collector):
    """Artifacts stored inside the block are recorded with this collector (a connector that read the device itself)."""
    tok = _COLLECTOR.set(collector)
    try: yield
    finally: _COLLECTOR.reset(tok)

def on_item(item_id, result_id, asset_id, op, command, collector=None, who="system"):
    r = q("SELECT * FROM linux_evid_results WHERE id=?", (result_id,), one=True) or {}
    a = q("SELECT name, org_id FROM assets WHERE id=?", (asset_id,), one=True) or {}
    net = (r.get("domain") or "linux") in ("network", "windows")   # evidence derived from stored configuration, not pulled over SSH
    col = collector or _COLLECTOR.get() or ("derived" if net else "ssh"); ts = utcnow()
    from .. import meta
    ex("UPDATE linux_evid_items SET collector=?, op_id=?, collected_start=COALESCE(collected_start,?), collected_end=COALESCE(collected_end,?), mmit_version=?, target_label=?, "
       "redaction_ver=?, mime='text/plain', derivation=?, max_age_days=?, tenant_id=? WHERE id=?",
       (col, None if col == "upload" else op, ts, ts, meta.APP_VERSION, a.get("name"), 0 if col == "upload" else REDACTION_VER, "excerpt" if net and col == "derived" else None,
        max_age(r.get("severity"), framework_key(r), r.get("rule")), a.get("org_id"), item_id))
    it = q("SELECT sha256, size FROM linux_evid_items WHERE id=?", (item_id,), one=True) or {}
    event(item_id, who, "created", {"sha256": it.get("sha256"), "size": it.get("size"), "collector": col, "op": op, "result": result_id},
          extra=f" asset={asset_id} ctrl={r.get('rule')} collector={col} op={op}")
    if col != "upload":   # supersede, never overwrite
        for old in q("SELECT i.id FROM linux_evid_items i JOIN linux_evid_results r ON r.id=i.result_id WHERE r.asset_id=? AND r.rule=? AND i.op=? AND i.id<? AND i.superseded_by IS NULL",
                     (asset_id, r.get("rule"), op, item_id)):
            ex("UPDATE linux_evid_items SET superseded_by=? WHERE id=?", (item_id, old["id"])); event(old["id"], who, "superseded", {"by": item_id})

le.ITEM_HOOKS[:] = [h for h in le.ITEM_HOOKS if getattr(h, "__name__", "") != "on_item"] + [on_item]

def purge(aid, who, today=None):
    """Delete a superseded artifact's file after the retention period. Refuses held, referenced (packaged) or not-superseded artifacts. Returns reason or None."""
    it = q("SELECT * FROM linux_evid_items WHERE id=?", (aid,), one=True)
    if not it: return "no such artifact"
    if it.get("legal_hold"): return "on legal hold"
    if not it.get("superseded_by"): return "not superseded (still the current evidence)"
    if q("SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='packaged'", (aid,), one=True): return "referenced by an evidence package"
    t = _parse(it.get("collected_end")) or _parse(it.get("ts")); keep = int(setting("evidence_retention_days", "1095") or 1095)
    if t and ((today or dt.datetime.now(dt.timezone.utc)) - t).days < keep: return f"younger than the retention period ({keep} days)"
    try: os.remove(it["path"])
    except OSError: pass
    event(aid, who, "purged", {"reason": "retention", "tombstone": True, "sha256": it["sha256"]})
    ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), who, f"evidence: purge artifact={aid} reason=retention"))
    return None

# ---------------- AI-proposal and sign-off bookkeeping ----------------
def ai_proposal(rid): return q("SELECT * FROM control_eval WHERE result_id=? AND method='ai' AND state='proposed' ORDER BY id DESC LIMIT 1", (rid,), one=True)

def snapshot(ref):
    r = dict(q("SELECT id,asset_id,rule,plan_id,verdict,reason,manifest_sha,domain FROM linux_evid_results WHERE id=?", (ref,), one=True) or {})
    p = ai_proposal(ref); r["requested_by"] = (p or {}).get("requested_by"); r["ai_proposal"] = (p or {}).get("id")
    try: cap = q("SELECT assignee FROM capture_tasks WHERE result_id=? ORDER BY id DESC LIMIT 1", (ref,), one=True)
    except Exception: cap = None
    if cap: r["requested_by"] = cap["assignee"]   # whoever supplied the evidence cannot sign it off
    return r

def store_upload(rid, asset_id, filename, data, who, derivation=None, collector="upload"):
    """Store one uploaded or snapshotted file as an artifact of result rid (custody chain, SHA-256). Returns the item id."""
    d = os.path.join(le.EVID_ROOT, str(asset_id), f"attach-{rid}"); os.makedirs(d, exist_ok=True)
    fn = re.sub(r"[^\w.-]", "_", os.path.basename(filename or ""))[:80] or "attachment"; p, n = os.path.join(d, fn), 1
    while os.path.exists(p): p = os.path.join(d, f"{n}-{fn}"); n += 1
    open(p, "wb").write(data)
    iid = ex("INSERT INTO linux_evid_items(result_id,op,command,rc,path,sha256,size,ts) VALUES(?,?,?,?,?,?,?,?)", (rid, "attachment:" + fn, f"uploaded by {who}", 0, p, le._sha(data), len(data), now()))
    on_item(iid, rid, asset_id, "attachment:" + fn, "upload", collector=collector, who=who)
    if derivation: ex("UPDATE linux_evid_items SET derivation=? WHERE id=?", (derivation, iid))
    for h in UPLOAD_HOOKS:   # B-24: OCR of images, PDFs and text. A hook must never break an upload.
        try: h(iid, rid, asset_id, filename, who, derivation, collector)
        except Exception: pass
    return iid

UPLOAD_HOOKS = []   # callable(item_id, result_id, asset_id, filename, who, derivation, collector) after each stored upload (set by app/p4/ocr.py)
INTERNAL = {}   # key -> fn(org_id, asset_id|None) -> [{title, href, ts, record_json}]

def register_internal_source(key, fn):
    """Let a module offer MMIT's own records as evidence. Each use stores a derivation='internal_snapshot' artifact."""
    INTERNAL[key] = fn

def use_internal(key, org_id, asset_id, rid, who):
    """Snapshot what the internal source (by key) returns now as artifacts of result rid. Returns the new item ids."""
    if key not in INTERNAL: raise ValueError("unknown internal source")
    ids = []
    for rec in INTERNAL[key](org_id, asset_id):
        body = json.dumps({"title": rec.get("title"), "href": rec.get("href"), "ts": rec.get("ts"), "record": rec.get("record_json")}, indent=1, sort_keys=True, default=str).encode()
        ids.append(store_upload(rid, asset_id, f"{key}-{len(ids) + 1}.json", body, who, derivation="internal_snapshot", collector="internal:" + key))
    return ids

def precheck(u, rid, decision, note, password):
    """Everything signoff() would refuse, checked before an attachment is stored. Raises ValueError or HTTPException(403)."""
    from . import approvals
    if decision not in ("pass", "fail", "na"): raise ValueError("verdict must be pass, fail or na")
    if not (note or "").strip(): raise ValueError("a sign-off note is required")
    err = approvals.check_sod(u, "evidsign", rid) or approvals.reauth(u, password)
    if err: raise HTTPException(403, err)

def discard(iid, who, reason):
    """Remove an artifact stored for an action that then failed: delete the file and leave a tombstone event in its custody chain."""
    it = q("SELECT path, sha256 FROM linux_evid_items WHERE id=?", (iid,), one=True)
    if not it: return
    try: os.remove(it["path"])
    except OSError: pass
    event(iid, who, "purged", {"reason": reason, "tombstone": True, "sha256": it["sha256"]})

def signoff(u, rid, decision, note, password):
    """E-signed sign-off on the shared route. Returns the effective verdict or raises ValueError / HTTPException(403)."""
    from . import approvals
    r = q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True)
    if decision not in ("pass", "fail", "na"): raise ValueError("verdict must be pass, fail or na")
    if not (note or "").strip(): raise ValueError("a sign-off note is required")
    rec, err = approvals.sign(u, password, "evidsign", rid, decision, note.strip()[:300], force=True)
    if err or not rec: raise HTTPException(403, err or "E-signature failed")
    days = max_age(r.get("severity"), framework_key(r), r.get("rule")); exp = (dt.date.today() + dt.timedelta(days=days)).isoformat()
    ex("UPDATE linux_evid_results SET signoff_esign_id=?, signoff_expires=?, signoff_state='signed' WHERE id=?", (rec["id"], exp, rid))
    p = ai_proposal(rid)
    if p:
        ok = p["result"] == decision
        ex("UPDATE control_eval SET state=?, decided_by=?, decided_ts=?, esign_id=?, expires=? WHERE id=?", ("final" if ok else "rejected", u["username"], now(), rec["id"], exp, p["id"]))
        if not ok: ex("INSERT INTO control_eval(result_id,asset_id,framework_key,ctrl_id,ts,method,inputs,result,reasoning,state,proposed_by,decided_by,decided_ts,esign_id,expires,tenant_id) "
                      "VALUES(?,?,?,?,?,'attest',?,?,?,'final',?,?,?,?,?,?)", (rid, r["asset_id"], p["framework_key"], p["ctrl_id"], now(), p["inputs"], decision, note.strip()[:1000],
                                                                              u["username"], u["username"], now(), rec["id"], exp, p["tenant_id"]))
    return le.signoff(rid, u["username"], decision, note)

def label(rid):
    """How a signed result was reached, for auditors."""
    e = q("SELECT method, state FROM control_eval WHERE result_id=? AND state='final' ORDER BY id DESC LIMIT 1", (rid,), one=True)
    if e and e["method"] == "ai": return "AI-assisted, human-approved"
    r = q("SELECT signoff_by FROM linux_evid_results WHERE id=?", (rid,), one=True) or {}
    return "Person-attested" if r.get("signoff_by") else ""

def expire_signoffs(today=None):
    """Signed results past signoff_expires go back to needing review; one alert each. Returns the count."""
    from .. import alerts, content
    t = (today or dt.date.today()).isoformat(); n = 0
    for r in q("SELECT * FROM linux_evid_results WHERE signoff_by IS NOT NULL AND signoff_expires IS NOT NULL AND signoff_expires<? AND COALESCE(signoff_state,'')!='expired'", (t,)):
        ex("UPDATE linux_evid_results SET signoff_state='expired', signoff_note=?, signoff_by=NULL, signoff_verdict=NULL WHERE id=?",
           (f"expired {t} (was {r['signoff_verdict']} by {r['signoff_by']} on {r['signoff_ts']}): " + (r["signoff_note"] or "")[:800], r["id"]))
        ex("UPDATE control_eval SET state='superseded' WHERE result_id=? AND state='final'", (r["id"],))
        pk = (q("SELECT id FROM fw_controls WHERE framework_id=? AND ctrl_id=?", (r["fw_id"], r["rule"]), one=True) or {}).get("id") if r["fw_id"] else None
        if pk:
            try: content.set_status(r["asset_id"], pk, "Not_Reviewed", "evidence-expiry", "auto", details=f"Sign-off expired {t}: fresh evidence and a new sign-off are needed")
            except Exception: pass
        org = (q("SELECT org_id FROM assets WHERE id=?", (r["asset_id"],), one=True) or {}).get("org_id")
        alerts.fire("EVIDENCE_SIGNOFF_EXPIRED", "warning", f"Evidence sign-off expired: {r['plan_id']} {r['rule']} on asset #{r['asset_id']} needs fresh evidence and a new sign-off.", org_id=org, asset_id=r["asset_id"])
        try:
            from . import tenancy as _ten
            _ten.emit("evidence.expired", {"result_id": r["id"], "asset_id": r["asset_id"], "plan_id": r["plan_id"], "rule": r["rule"], "expired_on": t}, org_id=org)
        except Exception: pass
        ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", f"evidence: sign-off expired result={r['id']} asset={r['asset_id']} ctrl={r['rule']}"))
        n += 1
    return n

# ---------------- stale list ----------------
def current_items(asset_ids=None):
    rows = q("SELECT i.*, r.asset_id, r.rule, r.plan_id, r.title, r.severity, r.domain, r.fw_id, a.name AS asset FROM linux_evid_items i JOIN linux_evid_results r ON r.id=i.result_id "
             "JOIN assets a ON a.id=r.asset_id WHERE i.superseded_by IS NULL AND i.op NOT LIKE 'attachment:%' ORDER BY a.name COLLATE NOCASE, r.rule, i.op")
    vis = {a["id"] for a in q("SELECT id FROM assets")}   # tenant-scoped by the database scope hook
    return [r for r in rows if r["asset_id"] in vis and (asset_ids is None or r["asset_id"] in asset_ids)]

def stale_rows():
    out = {}
    for it in current_items():
        k = (it["asset_id"], it["rule"]); f = freshness(it)
        o = out.setdefault(k, dict(asset_id=it["asset_id"], asset=it["asset"], rule=it["rule"], plan_id=it["plan_id"], title=it["title"], domain=it["domain"] or "linux",
                                   framework=framework_key(it), states=[], newest=it.get("collected_end") or it["ts"]))
        o["states"].append(f)
    rows = []
    for o in out.values():
        o["state"] = worst(o.pop("states"))
        if o["state"] in ("due", "stale"): rows.append(o)
    return sorted(rows, key=lambda r: ((r["asset"] or "").lower(), r["framework"], r["rule"]))

def tick():
    """Daily: expire sign-offs and raise one stale-evidence alert per asset."""
    k = "evidence_tick_day"; today = dt.date.today().isoformat()
    if setting(k) == today: return
    ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, today))
    expire_signoffs()
    from .. import alerts
    per = {}
    for r in stale_rows(): per.setdefault(r["asset_id"], []).append(r)
    for aid, rs in per.items():
        org = (q("SELECT org_id FROM assets WHERE id=?", (aid,), one=True) or {}).get("org_id")
        alerts.fire("EVIDENCE_STALE", "info", f"{len(rs)} controls need fresh evidence on asset #{aid}", org_id=org, asset_id=aid)


# ---------------- evidence package (B-26, first part) ----------------
def _slug(s): import re; return re.sub(r"[^\w.-]+", "-", s or "").strip("-")[:60] or "artifact"

class OscalError(Exception): pass

def _u(*parts):
    import uuid; return str(uuid.uuid5(uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8"), "|".join(str(p) for p in parts)))

def _tok(s):
    import re; s = re.sub(r"[^A-Za-z0-9._-]", "-", str(s or "control")); return s if re.match(r"[A-Za-z_]", s) else "c-" + s

def _iso(ts):
    t = _parse(ts); return (t or dt.datetime.now(dt.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")

def _class(r):
    from . import aieval
    cc = aieval.control_class(r.get("fw_id"), r["rule"], json.loads(r.get("ctrl_ids") or "[]"))
    return (cc or {}).get("class") or {"auto": "A", "ai": "B", "manual": "C"}.get(r.get("bucket"), "B")

def oscal_results(org_id, rows, files, include_artifacts, version):
    """OSCAL 1.2.3 assessment-results: one result per asset, one observation per artifact, one finding per decided control. Validated against the bundled
    schema; raises OscalError (the build fails closed) when it does not validate."""
    from . import grc
    by_asset = {}
    for it in rows: by_asset.setdefault(it["asset_id"], []).append(it)
    tool = _u("mmit-tool", version); results = []
    for aid, its in sorted(by_asset.items()):
        obs, finds, seen, times = [], {}, set(), []
        for it in its:
            if f"evidence/artifacts/{it['id']}.json" not in files and include_artifacts: continue
            times.append(_iso(it["collected_end"] or it["ts"])); cls = _class(it); col = it["collector"] or "ssh"
            meth = ["TEST"] if cls == "A" else (["EXAMINE", "TEST"] if cls == "B" and col in ("ssh", "api", "snmpv3", "agent", "probe") else ["EXAMINE"] if cls == "B" else ["EXAMINE", "INTERVIEW"] if col == "upload" else ["EXAMINE"])
            href = f"evidence/artifacts/{it['id']}-{_slug(it['asset'])}-{_slug(it['op'])}.txt"
            re_ = {"description": f"SHA-256 {it['sha256']}"}
            if include_artifacts: re_["href"] = href
            ou = _u("obs", it["id"])
            obs.append({"uuid": ou, "title": f"{it['plan_id']} {it['op']}", "description": f"Evidence for {it['rule']} collected by {col}" + (f" (derived: {it['derivation']})" if it["derivation"] else ""),
                        "methods": meth, "types": ["historical" if it["superseded_by"] else "finding"], "collected": _iso(it["collected_end"] or it["ts"]), "relevant-evidence": [re_],
                        "origins": [{"actors": [{"type": "tool", "actor-uuid": tool}]}]})
            if not it["superseded_by"]:
                r = q("SELECT * FROM linux_evid_results WHERE id=?", (it["result_id"],), one=True); eff = le.effective(r)
                if eff in ("pass", "fail"):
                    f = finds.setdefault(it["rule"], {"uuid": _u("find", aid, it["rule"]), "title": it["title"] or it["rule"], "description": f"{it['plan_id']}: " + (r["reason"] or "")[:300],
                        "target": {"type": "objective-id", "target-id": _tok(it["rule"]), "status": {"state": "satisfied" if eff == "pass" else "not-satisfied", "reason": "pass" if eff == "pass" else "fail"}},
                        "related-observations": []})
                    f["related-observations"].append({"observation-uuid": ou})
        if not obs: continue
        results.append({"uuid": _u("res", org_id, aid), "title": (its[0]["asset"] or f"asset {aid}") + " evidence", "description": f"Evidence-based assessment of asset #{aid} generated by MMIT {version}",
                        "start": min(times) if times else _iso(None), "end": max(times) if times else _iso(None), "reviewed-controls": {"control-selections": [{"include-all": {}}]},
                        "observations": obs, **({"findings": sorted(finds.values(), key=lambda x: x["target"]["target-id"])} if finds else {})})
    doc = {"assessment-results": {"uuid": _u("ar", org_id), "metadata": {"title": "MMIT evidence assessment results", "last-modified": _iso(None), "version": dt.date.today().isoformat(), "oscal-version": grc.OSCAL_VERSION},
                                  "import-ap": {"href": "#"}, "results": results or [{"uuid": _u("res", org_id, 0), "title": "No evidence in scope", "description": "No evidence artifacts matched the scope and period.",
                                                                                      "start": _iso(None), "reviewed-controls": {"control-selections": [{"include-all": {}}]}}]}}
    errs = grc.validate_oscal(doc)
    if errs: raise OscalError("OSCAL assessment-results failed the schema check: " + "; ".join(errs[:3]))
    return doc

def summarize(files):
    """{artifacts: {id: {key, sha, superseded_by}}, findings: {asset/control: state}, esign: [ids]} from a package's files (bytes by path)."""
    out = {"artifacts": {}, "findings": {}, "esign": []}
    for p, d in files.items():
        if p.startswith("evidence/artifacts/") and p.endswith(".json"):
            s = json.loads(d); out["artifacts"][str(s["id"])] = {"key": f"{s['asset']}|{','.join(s['controls'])}|{s['op_id']}", "sha": s["sha256"], "superseded_by": s.get("superseded_by")}
    if "oscal/assessment-results.json" in files:
        for res in json.loads(files["oscal/assessment-results.json"])["assessment-results"]["results"]:
            for f in res.get("findings", []): out["findings"][f"{res['title']}|{f['target']['target-id']}"] = f["target"]["status"]["state"]
    if "change/approvals-ledger.json" in files:
        out["esign"] = sorted(str(r["id"]) for r in json.loads(files["change/approvals-ledger.json"])["records"])
    return out

def diff(old, new):
    """What changed between two package summaries (old = earlier). Lists are sorted so the output is stable."""
    oa, na = old["artifacts"], new["artifacts"]
    def _cur(a):  # newest non-superseded artifact per key, so a replaced file compares against its replacement
        m = {}
        for k in sorted(a, key=int):
            if not a[k].get("superseded_by"): m[a[k]["key"]] = (k, a[k])
        return m
    ok_, nk = _cur(oa), _cur(na)
    changed = [{"key": k, "old_artifact": ok_[k][0], "new_artifact": nk[k][0], "old_sha256": ok_[k][1]["sha"], "new_sha256": nk[k][1]["sha"]} for k in sorted(nk) if k in ok_ and ok_[k][1]["sha"] != nk[k][1]["sha"]]
    fchg = [{"control": k, "old": old["findings"].get(k), "new": new["findings"].get(k)} for k in sorted(set(old["findings"]) | set(new["findings"])) if old["findings"].get(k) != new["findings"].get(k)]
    return {"artifacts_added": sorted(set(na) - set(oa), key=int), "artifacts_removed": sorted(set(oa) - set(na), key=int),
            "artifacts_superseded": sorted([k for k, v in na.items() if v.get("superseded_by") and not (oa.get(k) or {}).get("superseded_by")], key=int),
            "evidence_changed": changed, "results_changed": fchg, "attestations_added": sorted(set(new["esign"]) - set(old["esign"]), key=int)}

def package_files(org_id, since="", until="", who="system", include_artifacts=True, against=None):
    """Files for the signed audit package: artifacts, sidecars, custody.jsonl, chain-check.json, ai/runs.json. Returns (files, esign refs, manifest counts)."""
    from . import aiprov
    rows = q("SELECT i.*, r.asset_id, r.rule, r.plan_id, r.title, r.domain, r.fw_id, r.signoff_esign_id, a.name AS asset FROM linux_evid_items i JOIN linux_evid_results r ON r.id=i.result_id "
             "JOIN assets a ON a.id=r.asset_id WHERE a.org_id=? ORDER BY i.id", (org_id,))
    rows = [r for r in rows if (not since or (r["ts"] or "") >= since) and (not until or (r["ts"] or "")[:10] <= until)]
    files, custody, checks, refs = {}, [], [], set()
    for it in rows:
        evs = q("SELECT * FROM evidence_events WHERE artifact_id=? ORDER BY id", (it["id"],))
        if any(e["kind"] == "purged" for e in evs): continue
        try: data = open(it["path"], "rb").read()
        except OSError: continue
        base = f"evidence/artifacts/{it['id']}-{_slug(it['asset'])}-{_slug(it['op'])}.txt"
        if include_artifacts:
            files[base] = data
            files[f"evidence/artifacts/{it['id']}.json"] = json.dumps({"id": it["id"], "asset": it["target_label"] or it["asset"], "controls": [it["rule"]], "framework": framework_key(it),
                "collector": it["collector"], "op_id": it["op_id"], "collected_start": it["collected_start"], "collected_end": it["collected_end"], "sha256": it["sha256"], "size": it["size"],
                "mime": it["mime"], "redaction_ver": it["redaction_ver"], "parent_id": it["parent_id"], "derivation": it["derivation"], "freshness": freshness(it), "file": base,
                "superseded_by": it["superseded_by"], "custody": [{"ts": e["ts"], "who": e["who"], "kind": e["kind"], "hash": e["hash"]} for e in evs]}, indent=1, sort_keys=True).encode()
        custody += [json.dumps({k: e[k] for k in ("artifact_id", "ts", "who", "kind", "detail", "prev_hash", "hash")}, sort_keys=True) for e in evs]
        v = verify_chain(it["id"], evs); checks.append({"artifact_id": it["id"], "ok": v["ok"], "reason": v["reason"]})
        if it["signoff_esign_id"]: refs.add(("evidsign", str(it["result_id"])))
    files["evidence/custody.jsonl"] = ("\n".join(custody) + ("\n" if custody else "")).encode()
    files["evidence/chain-check.json"] = json.dumps({"ok": all(c["ok"] for c in checks), "artifacts": checks}, indent=1).encode()
    res_ids = {it["result_id"] for it in rows}; runs = []
    for ce in q("SELECT * FROM control_eval WHERE method='ai' AND state IN ('final','proposed','rejected','superseded') ORDER BY id"):
        if ce["result_id"] not in res_ids: continue
        run = q("SELECT * FROM ai_runs WHERE id=?", (ce["ai_run_id"],), one=True) or {}
        runs.append({"control": ce["ctrl_id"], "framework": ce["framework_key"], "asset_id": ce["asset_id"], "state": ce["state"], "result": ce["result"], "model": run.get("model"),
                     "model_digest": run.get("model_digest"), "template_version": run.get("template_version"), "prompt_sha256": run.get("prompt_sha"),
                     "prompt": run.get("prompt_redacted") if aiprov.cfg()["ai_package_prompts"] == "on" else None, "proposal": run.get("response"), "citations": json.loads(run.get("citations") or "[]"),
                     "approved_by": ce["decided_by"], "esign_id": ce["esign_id"], "label": "AI-assisted, human-approved" if ce["state"] == "final" else "AI-proposed, not approved"})
    files["ai/runs.json"] = json.dumps(runs, indent=1, default=str).encode()
    for it in rows:
        if f"evidence/artifacts/{it['id']}.json" in files: event(it["id"], who, "packaged", {"org": org_id})
    from .. import meta as _m
    live = [it for it in rows if not any(e["kind"] == "purged" for e in q("SELECT kind FROM evidence_events WHERE artifact_id=?", (it["id"],)))]
    doc = oscal_results(org_id, live, files if include_artifacts else {}, include_artifacts, _m.APP_VERSION); files["oscal/assessment-results.json"] = json.dumps(doc, indent=1).encode()
    if against is not None: files["diff.json"] = json.dumps(diff(summarize(against), summarize({p: d for p, d in files.items() if p != "diff.json"})), indent=1).encode()
    try:   # B-24: OCR index (hashes and engine of every OCR run); the text itself is the derived artifact above
        from . import ocr as _ocr; files.update(_ocr.package_files(org_id))
    except Exception: pass
    counts = {"artifacts": sum(1 for p in files if p.startswith("evidence/artifacts/") and p.endswith(".txt")), "custody_events": len(custody),
              "ai_assisted_controls": sum(1 for r in runs if r["state"] == "final")}
    return files, refs, counts

def verify_package(z, names):
    """Extra checks for verify_zip: artifact hashes against sidecars, and every artifact's custody chain from custody.jsonl."""
    probs = []
    if "oscal/assessment-results.json" in names:
        from . import grc
        doc = json.loads(z.read("oscal/assessment-results.json")); errs = grc.validate_oscal(doc)
        probs += [f"assessment-results.json: {e}" for e in errs[:5]]
        for res in doc["assessment-results"]["results"]:
            for o in res.get("observations", []):
                for ev_ in o.get("relevant-evidence", []):
                    h = ev_.get("href")
                    if h and h not in names: probs.append(f"assessment-results.json: href not in the package: {h}")
                    elif h:
                        sha = hashlib.sha256(z.read(h)).hexdigest()
                        if sha not in ev_.get("description", ""): probs.append(f"assessment-results.json: hash for {h} does not match the file")
    if "evidence/custody.jsonl" not in names: return probs
    chains = {}
    for ln in z.read("evidence/custody.jsonl").decode().splitlines():
        if ln.strip(): e = json.loads(ln); chains.setdefault(e["artifact_id"], []).append(e)
    for n in sorted(names):
        if not (n.startswith("evidence/artifacts/") and n.endswith(".json")): continue
        sc = json.loads(z.read(n)); f = sc.get("file")
        if f not in names: probs.append(f"missing artifact file: {f}"); continue
        if hashlib.sha256(z.read(f)).hexdigest() != sc.get("sha256"): probs.append(f"artifact changed: {f}")
        prev = ZERO; evs = chains.get(sc["id"], [])
        if len(evs) < len(sc.get("custody") or []): probs.append(f"custody chain incomplete for artifact {sc['id']}")
        for e in evs:
            if e["prev_hash"] != prev or chash(prev, e["artifact_id"], e["ts"], e["who"], e["kind"], json.loads(e["detail"] or "{}")) != e["hash"]:
                probs.append(f"custody chain broken for artifact {sc['id']} at {e['kind']} {e['ts']}"); break
            prev = e["hash"]
    return probs

# ---------------- routes ----------------
def _item(u, iid, write=False):
    it = q("SELECT i.*, r.asset_id, r.rule, r.plan_id, r.title, r.domain FROM linux_evid_items i JOIN linux_evid_results r ON r.id=i.result_id WHERE i.id=?", (iid,), one=True)
    if not it: raise HTTPException(404)
    from .stigview import _asset
    _asset(u, it["asset_id"], write)   # 404 for another tenant's asset (scoped query), 403 for read-only
    return it

@router.get("/evidence/stale")
def r_stale(request: Request, u=Depends(user)):
    require(u, *READ); return render(request, "evidence_stale.html", u, rows=stale_rows())

@router.get("/evidence/stale.csv")
def r_stale_csv(u=Depends(user)):
    require(u, *READ)
    import io, csv
    b = io.StringIO(); w = csv.writer(b); w.writerow(["asset", "framework", "rule", "plan", "title", "state", "newest"])
    for r in stale_rows(): w.writerow([r["asset"], r["framework"], r["rule"], r["plan_id"], r["title"], r["state"], r["newest"]])
    return Response(b.getvalue(), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=stale-evidence.csv"})

@router.get("/evidence/{iid:int}")
def r_detail(request: Request, iid: int, msg: str = "", hl: str = "", u=Depends(user)):
    require(u, *READ); it = _item(u, iid)
    evs = q("SELECT * FROM evidence_events WHERE artifact_id=? ORDER BY id", (iid,))
    try: text = open(it["path"], errors="replace").read()[:200000]
    except OSError: text = ""
    s, e = (int(x) for x in hl.split("-", 1)) if hl.count("-") == 1 and hl.replace("-", "").isdigit() else (0, 0)
    parts = (text[:s], text[s:e], text[e:]) if 0 <= s < e <= len(text) else (text, "", "")
    return render(request, "evidence_detail.html", u, it=it, evs=evs, parts=parts, fresh=freshness(it), msg=msg,
                  derived=q("SELECT id, op FROM linux_evid_items WHERE parent_id=? ORDER BY id", (iid,)), can_hold=bool(u.get("is_platform_admin") or {"ISSO", "Admin"} & set(u.get("group_list") or [])))

_EXT = {"image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "image/bmp": ".bmp", "image/tiff": ".tif", "image/webp": ".webp", "application/pdf": ".pdf"}

@router.get("/evidence/{iid:int}/download")
def r_download(iid: int, u=Depends(user)):
    require(u, *READ); it = _item(u, iid)
    try: data = open(it["path"], "rb").read()
    except OSError: raise HTTPException(404, "file purged or missing")
    event(iid, u["username"], "exported", {"sha256": it["sha256"]})
    return Response(data, media_type=it.get("mime") or "text/plain", headers={"X-Evidence-SHA256": it["sha256"] or "", "Content-Disposition": f"attachment; filename=evidence-{iid}{_EXT.get(it.get('mime') or '', '.txt')}"})

@router.post("/evidence/{iid:int}/verify")
def r_verify(iid: int, u=Depends(user)):
    require(u, "ISSO", "Auditor", "Admin"); it = _item(u, iid); v = verify_chain(iid)
    event(iid, u["username"], "verify_ok" if v["ok"] else "verify_failed", {"reason": v["reason"]})
    if not v["ok"]:
        from .. import alerts
        org = (q("SELECT org_id FROM assets WHERE id=?", (it["asset_id"],), one=True) or {}).get("org_id")
        alerts.fire("EVIDENCE_VERIFY_FAILED", "critical", f"Evidence artifact #{iid} failed verification: {v['reason']}", org_id=org, asset_id=it["asset_id"])
    return RedirectResponse(f"/evidence/{iid}?msg=" + ("Verified: " if v["ok"] else "VERIFICATION FAILED: ") + v["reason"], 303)

@router.post("/evidence/{iid:int}/hold")
def r_hold(iid: int, reason: str = Form(""), u=Depends(user)):
    require(u, "ISSO", "Admin"); it = _item(u, iid, True)
    on = not it.get("legal_hold")
    if on and not reason.strip(): return RedirectResponse(f"/evidence/{iid}?msg=A reason is required for a legal hold", 303)
    ex("UPDATE linux_evid_items SET legal_hold=?, hold_reason=? WHERE id=?", (1 if on else 0, reason.strip()[:300] if on else None, iid))
    event(iid, u["username"], "hold_on" if on else "hold_off", {"reason": reason.strip()[:300]})
    return RedirectResponse(f"/evidence/{iid}?msg=Legal hold " + ("on" if on else "off"), 303)


# ── Pillar 147: Evidence Hash-Chain Verification & Control Evaluation Hygiene ─

def audit_evidence_chain_eval(*, top_n: int = 25) -> dict:
    """Audit evidence_events and control_eval for verify_failed custody events, failing final evaluations, and controls marked needs_evidence/insufficient."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        ev = [dict(r) for r in q("SELECT id, artifact_id, kind, detail FROM evidence_events ORDER BY id DESC LIMIT 500")]
    except Exception:
        ev = []
    try:
        ce = [dict(r) for r in q("SELECT id, framework_key, ctrl_id, result, state FROM control_eval ORDER BY id DESC LIMIT 500")]
    except Exception:
        ce = []
    verify_failed = [e for e in ev if (e.get("kind") or "").lower() == "verify_failed"]
    failing_final = [c for c in ce if (c.get("state") or "").lower() == "final" and (c.get("result") or "").lower() == "fail"]
    needs_ev = [c for c in ce if (c.get("state") or "").lower() in ("final", "proposed") and (c.get("result") or "").lower() in ("needs_evidence", "insufficient")]
    findings = []
    for e in verify_failed[:top_n]:
        findings.append({
            "severity": "critical",
            "category": "evidence_custody_verify_failed",
            "event_id": e.get("id"),
            "detail": f"Evidence custody event #{e.get('id')} for artifact #{e.get('artifact_id')} recorded verify_failed.",
        })
    for c in failing_final[:top_n]:
        findings.append({
            "severity": "high",
            "category": "control_eval_final_fail",
            "eval_id": c.get("id"),
            "detail": f"Final control evaluation #{c.get('id')} ({c.get('framework_key')} {c.get('ctrl_id')}) failed.",
        })
    for c in needs_ev[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "control_eval_needs_evidence",
            "eval_id": c.get("id"),
            "detail": f"Control evaluation #{c.get('id')} ({c.get('framework_key')} {c.get('ctrl_id')}) is '{c.get('result')}'.",
        })
    score = 100
    score -= min(45, len(verify_failed) * 25)
    score -= min(35, len(failing_final) * 15)
    score -= min(20, len(needs_ev) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.evidence_chain_eval.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_events": len(ev),
            "verify_failed_events": len(verify_failed),
            "total_evaluations": len(ce),
            "failing_final_evals": len(failing_final),
            "needs_evidence_evals": len(needs_ev),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/evidence-chain-eval-audit")
def api_evidence_chain_eval_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_evidence_chain_eval(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Evidence Hash-Chain Verification & Control Evaluation ({data['grade']} / {data['score']})",
            f"- Verify Failed: {sm['verify_failed_events']} | Failing Final Evals: {sm['failing_final_evals']} | Needs Evidence: {sm['needs_evidence_evals']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)

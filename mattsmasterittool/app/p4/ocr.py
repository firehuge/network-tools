"""OCR evidence ingestion (B-24), stacked on evidence custody v2 (B-09) and the shared evidence store.

Uploaded screenshots, scanned PDFs and text files get their text extracted locally (ocrengine: Tesseract, poppler, built-in PDF reader; all optional and
detected at run time). Only additions to the shared store: each OCR run is one ocr_results row (hashes of the source and of the extracted text, engine
and version, confidence) and the extracted text is stored as a derived artifact (derivation='ocr', parent_id = the source artifact) with its own SHA-256
and custody chain, so audit packages carry it. The text is redacted (redact_config) before it is stored or indexed; a PII hit is flagged, not blocked.
The text feeds three things: a search index (FTS5, LIKE fallback), expectation matching ("support": does the evidence name the device, show a recent
date, mention what the control asks for) and the optional AI review (B-23 sees the OCR text as an ordinary artifact, so its quotes are verified against it).
Nothing here signs anything: support is a suggestion; the person signs on the existing e-signed sign-off route."""
from __future__ import annotations
import os, re, json, hashlib, fnmatch, threading, datetime as dt
from fastapi import APIRouter, Request, Depends, HTTPException, Form, UploadFile, File
from fastapi.responses import RedirectResponse, Response, JSONResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from ..compliance import linux_evidence as le
from ..compliance.redact import redact_config
from . import evidence as ev, ocrengine as eng, pii_guard

router = APIRouter()
READ = ev.READ
SCHEMA = """
CREATE TABLE IF NOT EXISTS ocr_results(id INTEGER PRIMARY KEY, src_kind TEXT NOT NULL, src_id INTEGER NOT NULL, derived_id INTEGER, asset_id INTEGER, result_id INTEGER,
  control_pk INTEGER, tenant_id INTEGER, state TEXT NOT NULL, reason TEXT, method TEXT, engine TEXT, engine_version TEXT, lang TEXT, pages INTEGER, chars INTEGER,
  mean_conf REAL, source_sha256 TEXT, text_sha256 TEXT, mime TEXT, pii TEXT, requested_by TEXT, ts TEXT, done_ts TEXT, attempts INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS ix_ocr_src ON ocr_results(src_kind, src_id);
CREATE INDEX IF NOT EXISTS ix_ocr_state ON ocr_results(state);
CREATE INDEX IF NOT EXISTS ix_ocr_res ON ocr_results(result_id);
CREATE TABLE IF NOT EXISTS ocr_text(ocr_id INTEGER PRIMARY KEY, text TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS ocr_expectations(id INTEGER PRIMARY KEY, key TEXT NOT NULL, label TEXT NOT NULL, mode TEXT NOT NULL CHECK(mode IN ('all','any')),
  terms TEXT NOT NULL, required INTEGER DEFAULT 1, set_by TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS ocr_support(id INTEGER PRIMARY KEY, subject_kind TEXT, subject_ref TEXT, asset_id INTEGER, ts TEXT, who TEXT, inputs TEXT, inputs_sha256 TEXT,
  checks TEXT, verdict TEXT, suggested TEXT, note TEXT, tenant_id INTEGER);
CREATE INDEX IF NOT EXISTS ix_ocr_sup ON ocr_support(subject_kind, subject_ref, id);
"""
SETTING_KEYS = tuple(eng.DEFAULTS)
UPLOAD_EXT = (".png", ".jpg", ".jpeg", ".gif", ".bmp", ".tif", ".tiff", ".webp", ".pdf") + eng.TEXT_EXT
_FTS = {"ok": None}
_lock = threading.Lock()
DATA = os.path.join(os.path.dirname(__file__), "data", "ocr")

def sha(b): return hashlib.sha256(b).hexdigest()
def utcnow(): return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def migrate():
    with conn() as c:
        for tbl, cols in (("linux_evid_items", ()), ("stv_artifacts", (("parent_id", "INTEGER"), ("derivation", "TEXT")))):
            have = {r[1] for r in c.execute(f"PRAGMA table_info({tbl})")}
            for col, typ in cols:
                if have and col not in have: c.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {typ}")
        try: c.execute("CREATE VIRTUAL TABLE IF NOT EXISTS ocr_fts USING fts5(text, tokenize='unicode61')"); _FTS["ok"] = True
        except Exception: _FTS["ok"] = False

def fts_ok():
    if _FTS["ok"] is None: migrate()
    return bool(_FTS["ok"])

# ---------------- settings and engine ----------------
def cfg():
    out = dict(eng.DEFAULTS)
    for r in q("SELECT k, v FROM settings WHERE k LIKE 'ocr\\_%' ESCAPE '\\'"):
        if r["k"] in SETTING_KEYS and r["v"] not in (None, ""): out[r["k"]] = r["v"]
    return out

def enabled(c=None): return (c or cfg())["ocr_enabled"] != "off"

def engine():
    return eng.engine_info(cfg())

def _audit_sys(who, text): ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), who or "system", text))

# ---------------- queue ----------------
def _item(iid):
    return q("SELECT i.*, r.asset_id, r.id AS rid FROM linux_evid_items i JOIN linux_evid_results r ON r.id=i.result_id WHERE i.id=?", (iid,), one=True)

def _purged(iid): return bool(q("SELECT 1 FROM evidence_events WHERE artifact_id=? AND kind='purged'", (iid,), one=True))

def _latest(kind, sid): return q("SELECT * FROM ocr_results WHERE src_kind=? AND src_id=? AND state!='superseded' ORDER BY id DESC LIMIT 1", (kind, sid), one=True)

def queue_item(iid, who, force=False):
    """Queue OCR of artifact iid. Returns the ocr_results id (an existing one when the same bytes are already queued or done), or None when it is not a candidate."""
    it = _item(iid)
    if not it or it.get("derivation") in ("ocr", "internal_snapshot") or not os.path.exists(it["path"] or ""): return None
    last = _latest("item", iid)
    if last and not force and last["source_sha256"] == it["sha256"] and last["state"] in ("queued", "running", "done", "empty"): return last["id"]
    a = q("SELECT org_id FROM assets WHERE id=?", (it["asset_id"],), one=True) or {}
    oid = ex("INSERT INTO ocr_results(src_kind,src_id,asset_id,result_id,tenant_id,state,source_sha256,requested_by,ts) VALUES('item',?,?,?,?, 'queued',?,?,?)",
             (iid, it["asset_id"], it["rid"], a.get("org_id"), it["sha256"], who, utcnow()))
    _audit_sys(who, f"ocr: queued artifact={iid} asset={it['asset_id']} sha={(it['sha256'] or '')[:12]}")
    return oid

def queue_stv(art_id, who, force=False):
    from .stigview import ADIR
    r = q("SELECT * FROM stv_artifacts WHERE id=? AND kind='file'", (art_id,), one=True)
    if not r or not r.get("path") or not os.path.realpath(r["path"]).startswith(os.path.realpath(ADIR) + os.sep): return None
    try: h = sha(open(r["path"], "rb").read())
    except OSError: return None
    last = _latest("stv", art_id)
    if last and not force and last["source_sha256"] == h and last["state"] in ("queued", "running", "done", "empty"): return last["id"]
    oid = ex("INSERT INTO ocr_results(src_kind,src_id,asset_id,control_pk,tenant_id,state,source_sha256,requested_by,ts) VALUES('stv',?,?,?,?, 'queued',?,?,?)",
             (art_id, r["asset_id"], r["control_pk"], r.get("tenant_id"), h, who, utcnow()))
    _audit_sys(who, f"ocr: queued stv artifact={art_id} asset={r['asset_id']} sha={h[:12]}")
    return oid

def on_upload(iid, rid, asset_id, filename, who, derivation=None, collector="upload"):
    """Called by evidence.store_upload after every stored upload. Never raises: an upload must not fail because of OCR."""
    try:
        if derivation or collector != "upload": return
        it = _item(iid)
        if not it: return
        with open(it["path"], "rb") as f: head = f.read(2048)
        kind = eng.sniff(head if len(head) < 2048 else head, filename)
        if kind == "unknown": return
        if kind != "text": ex("UPDATE linux_evid_items SET mime=? WHERE id=?", (eng.mime_for(kind), iid))
        if enabled():
            if queue_item(iid, who): kick()
    except Exception: pass

def on_stv_upload(art_id, who):
    try:
        if enabled() and queue_stv(art_id, who): kick()
    except Exception: pass
ev.UPLOAD_HOOKS[:] = [h for h in ev.UPLOAD_HOOKS if getattr(h, "__name__", "") != "on_upload"] + [on_upload]

# ---------------- worker ----------------
_worker = {"t": None}
def kick():
    """Start one background pass over the queue (does nothing in tests that set MMIT_OCR_NO_THREAD)."""
    if os.environ.get("MMIT_OCR_NO_THREAD") == "1": return
    t = _worker["t"]
    if t and t.is_alive(): return
    _worker["t"] = threading.Thread(target=drain, kwargs={"limit": 20}, daemon=True, name="mmit-ocr"); _worker["t"].start()

def drain(limit=5):
    n = 0
    if not _lock.acquire(blocking=False): return 0
    try:
        for r in q("SELECT id FROM ocr_results WHERE state='queued' ORDER BY id LIMIT ?", (limit,)):
            process(r["id"]); n += 1
    finally: _lock.release()
    return n

def tick():
    drain(3)
    ex("UPDATE ocr_results SET state='queued' WHERE state='running' AND ts<? AND attempts<3", ((dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),))
    ex("UPDATE ocr_results SET state='failed', reason='gave up after 3 attempts' WHERE state='running' AND ts<? AND attempts>=3", ((dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ"),))
    if enabled() and q("SELECT 1 FROM ocr_results WHERE state='no_engine' LIMIT 1", one=True) and engine()["ocr_ready"]:   # an engine appeared: retry the uploads that had to wait
        ex("UPDATE ocr_results SET state='queued', reason=NULL WHERE state='no_engine'")

def process(oid):
    """Run one queued OCR job. Returns the final state."""
    row = q("SELECT * FROM ocr_results WHERE id=?", (oid,), one=True)
    if not row or row["state"] not in ("queued", "running"): return row["state"] if row else None
    ex("UPDATE ocr_results SET state='running', attempts=attempts+1 WHERE id=?", (oid,))
    try: res = _run(row)
    except Exception as e: res = {"state": "failed", "reason": f"{type(e).__name__}: {str(e)[:160]}"}
    return res["state"]

def _fail(oid, state, reason, who=None):
    ex("UPDATE ocr_results SET state=?, reason=?, done_ts=? WHERE id=?", (state, reason[:300], utcnow(), oid))
    _audit_sys(who, f"ocr: {state} result={oid} reason={reason[:120]}"); return {"state": state, "reason": reason}

def _source(row):
    """(bytes, display name, sha, mime kind) of the OCR source, or raises ValueError with a plain reason."""
    if row["src_kind"] == "item":
        it = _item(row["src_id"])
        if not it: raise ValueError("source artifact no longer exists")
        if _purged(row["src_id"]) or not os.path.exists(it["path"] or ""): raise ValueError("source file is missing or purged")
        data = open(it["path"], "rb").read(); return data, re.sub(r"^attachment:", "", it["op"] or ""), it
    from .stigview import ADIR
    r = q("SELECT * FROM stv_artifacts WHERE id=?", (row["src_id"],), one=True)
    if not r or not r.get("path") or not os.path.realpath(r["path"]).startswith(os.path.realpath(ADIR) + os.sep) or not os.path.exists(r["path"]): raise ValueError("source file is missing")
    return open(r["path"], "rb").read(), r.get("fname") or "", r

_FIELDS_EMPTY_SQL = ("UPDATE ocr_results SET state='empty', done_ts=?, mime=?, method=?, engine=?, engine_version=?, lang=?, pages=?, chars=?, mean_conf=?, pii=?, reason=? WHERE id=?")
_FIELDS_DONE_SQL = ("UPDATE ocr_results SET derived_id=?, text_sha256=?, state='done', done_ts=?, mime=?, method=?, engine=?, engine_version=?, lang=?, pages=?, chars=?, mean_conf=?, pii=?, reason=? WHERE id=?")


def _run(row):
    oid = row["id"]; who = row.get("requested_by") or "ocr"
    c = cfg()
    if not enabled(c): return _fail(oid, "skipped", "OCR is turned off in the OCR settings", who)
    try: data, name, src = _source(row)
    except ValueError as e: return _fail(oid, "failed", str(e), who)
    if sha(data) != row["source_sha256"]: return _fail(oid, "failed", "the source file no longer matches its recorded SHA-256; not read", who)
    res = eng.extract(data, name, c)
    if res["state"] in ("no_engine", "failed", "skipped"):
        ex("UPDATE ocr_results SET mime=?, pages=? WHERE id=?", (eng.mime_for(res["kind"]), res.get("pages") or 0, oid)); return _fail(oid, res["state"], res["reason"] or res["state"], who)
    text = res["text"] or ""; pii = pii_guard.check(text); text = redact_config(text) if text else ""
    fields = dict(mime=eng.mime_for(res["kind"]), method=res["method"], engine=res["engine"], engine_version=res.get("engine_version") or "", lang=res.get("lang"), pages=res.get("pages") or 0,
                  chars=len(text), mean_conf=res.get("mean_conf"), pii=",".join(pii) or None, reason=res.get("reason") or None)
    if res["state"] == "empty" or not text.strip():
        ex(_FIELDS_EMPTY_SQL, (utcnow(), *fields.values(), oid))
        _audit_sys(who, f"ocr: empty result={oid} {row['src_kind']}={row['src_id']} engine={res['engine']}"); return {"state": "empty"}
    derived, tb = None, text.encode()
    if res["kind"] != "text":
        if row["src_kind"] == "item":
            derived = ev.store_upload(src["rid"], row["asset_id"], f"ocr-{row['src_id']}.txt", tb, who, derivation="ocr", collector="derived")
            ex("UPDATE linux_evid_items SET parent_id=?, mime='text/plain' WHERE id=?", (row["src_id"], derived))
        else:
            tb = text[:20000].encode(); text = text[:20000]
            derived = ex("INSERT INTO stv_artifacts(asset_id,control_pk,kind,text,fname,who,ts,tenant_id,parent_id,derivation) VALUES(?,?,?,?,?,?,?,?,?,?)",
                         (row["asset_id"], row["control_pk"], "ocr", text, f"ocr-{name}.txt"[:80], "ocr", now(), row["tenant_id"], row["src_id"], "ocr"))
            try:
                from . import cisextras; cisextras.backfill(50)
            except Exception: pass
    ex(_FIELDS_DONE_SQL, (derived, sha(tb), utcnow(), *fields.values(), oid))
    ex("INSERT OR REPLACE INTO ocr_text(ocr_id,text) VALUES(?,?)", (oid, text)); _index(oid, text)
    for old in q("SELECT id FROM ocr_results WHERE src_kind=? AND src_id=? AND id<? AND state IN ('done','empty')", (row["src_kind"], row["src_id"], oid)):
        ex("UPDATE ocr_results SET state='superseded' WHERE id=?", (old["id"],)); ex("DELETE FROM ocr_text WHERE ocr_id=?", (old["id"],)); _unindex(old["id"])
    _audit_sys(who, f"ocr: done result={oid} {row['src_kind']}={row['src_id']} derived={derived} engine={res['engine']} {res.get('engine_version') or ''} chars={len(text)} "
                    f"conf={'' if res.get('mean_conf') is None else round(res['mean_conf'])} src_sha={row['source_sha256'][:12]} text_sha={sha(tb)[:12]}" + (f" pii={','.join(pii)}" if pii else ""))
    return {"state": "done"}

def _index(oid, text):
    if fts_ok():
        try: ex("DELETE FROM ocr_fts WHERE rowid=?", (oid,)); ex("INSERT INTO ocr_fts(rowid,text) VALUES(?,?)", (oid, text))
        except Exception: pass

def _unindex(oid):
    if fts_ok():
        try: ex("DELETE FROM ocr_fts WHERE rowid=?", (oid,))
        except Exception: pass

# ---------------- search ----------------
def _hit(text, tokens):
    for t in tokens:
        m = re.search(re.escape(t), text, re.I)
        if m: return m.start(), m.end()
    return 0, 0

def search(qtext, limit=50, asset_id=None):
    """Tenant-scoped search of the OCR text. Returns [{ocr, snippet, start, end, item_id}]."""
    toks = re.findall(r"\w+", (qtext or "").lower())[:8]
    if not toks: return []
    vis = {a["id"] for a in q("SELECT id FROM assets")}; rows = []
    if fts_ok():
        m = " ".join(f'"{t}"' for t in toks[:-1]) + (" " if len(toks) > 1 else "") + f'"{toks[-1]}"*'
        try: rows = q("SELECT o.* FROM ocr_fts f JOIN ocr_results o ON o.id=f.rowid WHERE ocr_fts MATCH ? AND o.state='done' ORDER BY rank LIMIT 500", (m,))
        except Exception: rows = []
    if not rows and not fts_ok():
        rows = [r for r in q("SELECT o.*, t.text AS _t FROM ocr_results o JOIN ocr_text t ON t.ocr_id=o.id WHERE o.state='done'") if all(t in (r["_t"] or "").lower() for t in toks)]
    out = []
    for r in rows:
        if r["asset_id"] not in vis or (asset_id and r["asset_id"] != asset_id): continue
        text = (q("SELECT text FROM ocr_text WHERE ocr_id=?", (r["id"],), one=True) or {}).get("text") or ""
        s, e = _hit(text, toks); a, b = max(0, s - 60), min(len(text), e + 80)
        out.append({"ocr": r, "snippet": (text[a:b]).replace("\n", " "), "start": s, "end": e, "item_id": r["derived_id"] if r["src_kind"] == "item" else r["src_id"], "pre": text[a:s].replace("\n", " "), "hit": text[s:e], "post": text[e:b].replace("\n", " ")})
        if len(out) >= limit: break
    return out

# ---------------- expectations and support ----------------
MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
DATE_RX = (
    (re.compile(r"(?<!\d)(20\d\d)[-/.](0?[1-9]|1[0-2])[-/.](0?[1-9]|[12]\d|3[01])(?!\d)"), lambda m: (int(m[1]), int(m[2]), int(m[3]))),
    (re.compile(r"(?<!\d)(0?[1-9]|1[0-2])[-/.](0?[1-9]|[12]\d|3[01])[-/.](20\d\d)(?!\d)"), lambda m: (int(m[3]), int(m[1]), int(m[2]))),
    (re.compile(r"(?<!\d)(0?[1-9]|[12]\d|3[01])\s+(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?,?\s+(20\d\d)(?!\d)", re.I), lambda m: (int(m[3]), MONTHS[m[2][:3].lower()], int(m[1]))),
    (re.compile(r"\b(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+(0?[1-9]|[12]\d|3[01]),?\s+(20\d\d)(?!\d)", re.I), lambda m: (int(m[3]), MONTHS[m[1][:3].lower()], int(m[2]))),
)

def find_dates(text):
    out = []
    for rx, f in DATE_RX:
        for m in rx.finditer(text):
            try: out.append((dt.date(*f(m)), m.start(), m.end()))
            except ValueError: pass
    return sorted(out, key=lambda x: x[1])

def _term_rx(t): return re.compile(r"\s+".join(re.escape(p) for p in t.strip().split()), re.I)

def find_term(text, term):
    t = (term or "").strip()
    if len(t) < 2: return None
    m = _term_rx(t).search(text); return (m.start(), m.end()) if m else None

def builtin_expectations():
    try: return json.load(open(os.path.join(DATA, "expectations.json")))
    except (OSError, ValueError): return []

def expectations_for(keys):
    ks = [k.lower() for k in keys if k]
    rows = [dict(e, source="built-in") for e in builtin_expectations()] + [dict(r, terms=json.loads(r["terms"]), source="admin") for r in q("SELECT * FROM ocr_expectations ORDER BY id")]
    return [e for e in rows if any(fnmatch.fnmatch(k, (e["key"] or "").lower()) for k in ks)]

_TEXTS_SQL = {
    "o.result_id=?": "SELECT o.*, t.text FROM ocr_results o JOIN ocr_text t ON t.ocr_id=o.id WHERE o.state='done' AND o.result_id=? ORDER BY o.id",
    "o.src_kind='stv' AND o.asset_id=? AND o.control_pk=?": "SELECT o.*, t.text FROM ocr_results o JOIN ocr_text t ON t.ocr_id=o.id WHERE o.state='done' AND o.src_kind='stv' AND o.asset_id=? AND o.control_pk=? ORDER BY o.id",
}

def _texts(where, args):
    out = []
    for r in q(_TEXTS_SQL[where], args):
        out.append(dict(r, item_id=r["derived_id"] if r["src_kind"] == "item" and r["derived_id"] else r["src_id"] if r["src_kind"] == "item" else r["derived_id"]))
    return out

def evaluate(texts, names, keys, max_age_days, today=None):
    """Pure matcher. texts: [{item_id, text, ...}]. names: strings that should identify the device. Returns (checks, verdict). Offsets index the stored text."""
    today = today or dt.date.today(); checks = []
    def hits(term):
        for t in texts:
            h = find_term(t["text"], term)
            if h: return {"item_id": t["item_id"], "start": h[0], "end": h[1], "snippet": re.sub(r"\s+", " ", t["text"][max(0, h[0] - 40):h[1] + 40]).strip()}
        return None
    ids = [(n, hits(n)) for n in names if n and len(n) >= 3]; first = next((h for n, h in ids if h), None)
    checks.append({"label": "Names this device", "kind": "auto", "required": False, "found": bool(first), "hit": first, "detail": ("found " + next(n for n, h in ids if h)) if first else ("none of " + ", ".join(n for n, _ in ids) + " appears") if ids else "no device name or address to look for"})
    seen = [(d, t["item_id"], s, e, t["text"]) for t in texts for d, s, e in find_dates(t["text"])]
    recent = [x for x in seen if today - dt.timedelta(days=max_age_days) <= x[0] <= today + dt.timedelta(days=1)]
    best = max(recent, key=lambda x: x[0]) if recent else None
    checks.append({"label": f"Shows a date within {max_age_days} days", "kind": "auto", "required": False, "found": bool(best),
                   "hit": {"item_id": best[1], "start": best[2], "end": best[3], "snippet": re.sub(r"\s+", " ", best[4][max(0, best[2] - 40):best[3] + 40]).strip()} if best else None,
                   "detail": f"newest date {best[0].isoformat()}" if best else (f"dates seen are older or in the future (newest {max(x[0] for x in seen).isoformat()})" if seen else "no date found")})
    for e in expectations_for(keys):
        found = [(t, hits(t)) for t in e["terms"]]; ok = all(h for _, h in found) if e["mode"] == "all" else any(h for _, h in found)
        first = next((h for _, h in found if h), None)
        checks.append({"label": e["label"], "kind": "expectation", "required": bool(e.get("required", 1)), "found": ok, "hit": first, "source": e.get("source"),
                       "detail": ("found: " + ", ".join(t for t, h in found if h)) if ok else ("missing: " + ", ".join(t for t, h in found if not h))})
    req = [c for c in checks if c["required"]]
    if not texts: verdict = "no_text"
    elif req and all(c["found"] for c in req) and checks[1]["found"]: verdict = "supported"
    elif req and not any(c["found"] for c in req) and not checks[0]["found"]: verdict = "not_found"
    elif not req and checks[0]["found"] and checks[1]["found"]: verdict = "supported"
    else: verdict = "partial"
    return checks, verdict

def _note(verdict, checks, texts, who):
    found = [c["label"] for c in checks if c["found"]]; miss = [c["label"] for c in checks if not c["found"]]
    srcs = "; ".join(f"#{t['item_id']} (SHA-256 {t['source_sha256'][:12]}, {t['engine'] or 'text'}{'' if t['mean_conf'] is None else ' ' + str(round(t['mean_conf'])) + '%'})" for t in texts[:5])
    return (f"Reviewed OCR text of {srcs}. " + ("Found: " + "; ".join(found) + ". " if found else "") + ("Not found: " + "; ".join(miss) + ". " if miss else "") + f"[OCR support: {verdict}]").strip()[:900]

def _save_support(kind, ref, asset_id, tenant, who, texts, checks, verdict, note, suggested):
    inputs = [{"ocr_id": t["id"], "item_id": t["item_id"], "source_sha256": t["source_sha256"], "text_sha256": t["text_sha256"]} for t in texts]
    h = sha(json.dumps([inputs, [(c["label"], c["found"]) for c in checks]], sort_keys=True).encode())
    last = q("SELECT id, inputs_sha256 FROM ocr_support WHERE subject_kind=? AND subject_ref=? ORDER BY id DESC LIMIT 1", (kind, str(ref)), one=True)
    if last and last["inputs_sha256"] == h: return last["id"]
    sid = ex("INSERT INTO ocr_support(subject_kind,subject_ref,asset_id,ts,who,inputs,inputs_sha256,checks,verdict,suggested,note,tenant_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
             (kind, str(ref), asset_id, utcnow(), who, json.dumps(inputs), h, json.dumps(checks), verdict, suggested, note, tenant))
    _audit_sys(who, f"ocr: support {kind}={ref} asset={asset_id} verdict={verdict} inputs={len(inputs)}"); return sid

def support_for_result(rid, who="system", store=True):
    r = q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True)
    if not r: return None
    a = q("SELECT * FROM assets WHERE id=?", (r["asset_id"],), one=True) or {}
    try: ctrl = json.loads(r.get("ctrl_ids") or "[]")
    except ValueError: ctrl = []
    keys = [r.get("rule"), r.get("plan_id"), r.get("title"), *ctrl]
    texts = _texts("o.result_id=?", (rid,)); age = ev.max_age(r.get("severity"), ev.framework_key(r), r.get("rule"))
    checks, verdict = evaluate(texts, [a.get("name"), a.get("ip")], keys, age)
    suggested = "pass" if verdict == "supported" else ""
    note = _note(verdict, checks, texts, who) if texts else ""
    out = {"result_id": rid, "verdict": verdict, "suggested_verdict": suggested, "checks": checks, "note": note, "inputs": [{"ocr_id": t["id"], "item_id": t["item_id"], "source_sha256": t["source_sha256"], "text_sha256": t["text_sha256"]} for t in texts], "max_age_days": age}
    if store and texts: out["support_id"] = _save_support("result", rid, r["asset_id"], a.get("org_id"), who, texts, checks, verdict, note, suggested)
    return out

def support_for_stv(aid, pk, who="system", store=True):
    c = q("SELECT * FROM fw_controls WHERE id=?", (pk,), one=True) or {}; a = q("SELECT * FROM assets WHERE id=?", (aid,), one=True) or {}
    texts = _texts("o.src_kind='stv' AND o.asset_id=? AND o.control_pk=?", (aid, pk)); keys = [c.get("ctrl_id"), c.get("title")]
    checks, verdict = evaluate(texts, [a.get("name"), a.get("ip")], keys, ev.max_age("medium"))
    note = _note(verdict, checks, texts, who) if texts else ""
    out = {"asset_id": aid, "control_pk": pk, "verdict": verdict, "checks": checks, "note": note, "suggested_verdict": "", "inputs": [{"ocr_id": t["id"], "item_id": t["item_id"], "source_sha256": t["source_sha256"], "text_sha256": t["text_sha256"]} for t in texts]}
    if store and texts: out["support_id"] = _save_support("stv", f"{aid}:{pk}", aid, a.get("org_id"), who, texts, checks, verdict, note, "")
    return out

# ---------------- verify ----------------
def verify(oid):
    """Re-hash the source and the extracted text against what OCR recorded; compare the indexed text with the stored file. -> {ok, reason}."""
    row = q("SELECT * FROM ocr_results WHERE id=?", (oid,), one=True)
    if not row: return {"ok": False, "reason": "no such OCR record"}
    if row["state"] != "done": return {"ok": False, "reason": f"OCR state is {row['state']}"}
    try: data, _n, _s = _source(row)
    except ValueError as e: return {"ok": False, "reason": str(e)}
    if sha(data) != row["source_sha256"]: return {"ok": False, "reason": "source file does not match its recorded SHA-256"}
    t = (q("SELECT text FROM ocr_text WHERE ocr_id=?", (oid,), one=True) or {}).get("text")
    if row["src_kind"] == "item" and row["derived_id"]:
        d = q("SELECT path, sha256 FROM linux_evid_items WHERE id=?", (row["derived_id"],), one=True) or {}
        try: fb = open(d["path"], "rb").read()
        except (OSError, KeyError): return {"ok": False, "reason": "extracted text file is missing"}
        if sha(fb) != row["text_sha256"] or d.get("sha256") != row["text_sha256"]: return {"ok": False, "reason": "extracted text no longer matches its recorded SHA-256"}
        v = ev.verify_chain(row["derived_id"]); 
        if not v["ok"]: return {"ok": False, "reason": "custody chain of the extracted text: " + v["reason"]}
        if t is not None and t.encode() != fb: return {"ok": False, "reason": "search index differs from the stored text"}
    elif t is not None and sha(t.encode()) != row["text_sha256"] and row["src_kind"] != "stv": return {"ok": False, "reason": "indexed text no longer matches its recorded SHA-256"}
    return {"ok": True, "reason": f"source SHA-256 {row['source_sha256'][:12]} and text SHA-256 {(row['text_sha256'] or '')[:12]} match; engine {row['engine']} {row['engine_version'] or ''}".strip()}

# ---------------- audit package ----------------
def package_files(org_id):
    """ocr/index.json for the signed audit package: one entry per OCR record of the customer's assets (hashes and engine, not the text; the text is the derived artifact)."""
    rows = q("SELECT o.* FROM ocr_results o JOIN assets a ON a.id=o.asset_id WHERE a.org_id=? AND o.state!='superseded' ORDER BY o.id", (org_id,))
    keep = ("id", "src_kind", "src_id", "derived_id", "asset_id", "result_id", "control_pk", "state", "reason", "method", "engine", "engine_version", "lang", "pages", "chars", "mean_conf", "source_sha256", "text_sha256", "mime", "pii", "ts", "done_ts")
    return {"ocr/index.json": json.dumps([{k: r[k] for k in keep} for r in rows], indent=1, sort_keys=True).encode()} if rows else {}

# ---------------- template helpers ----------------
def ocr_info(iid):
    """For the evidence detail page: OCR record of artifact iid (as source or as extracted text), or None."""
    r = q("SELECT * FROM ocr_results WHERE (src_kind='item' AND src_id=?) AND state!='superseded' ORDER BY id DESC LIMIT 1", (iid,), one=True)
    role = "source"
    if not r:
        r = q("SELECT * FROM ocr_results WHERE src_kind='item' AND derived_id=? AND state!='superseded' ORDER BY id DESC LIMIT 1", (iid,), one=True); role = "text"
    if not r: return None
    t = (q("SELECT text FROM ocr_text WHERE ocr_id=?", (r["id"],), one=True) or {}).get("text") or ""
    it = q("SELECT mime FROM linux_evid_items WHERE id=?", (iid,), one=True) or {}
    return dict(r, role=role, text=t[:200000], binary=not (it.get("mime") or "text/plain").startswith("text/"), previewable=(it.get("mime") or "") in eng.IMAGE_MIME.values())
JINJA = {"ocr_info": ocr_info}

# ---------------- routes ----------------
def _roles(dom):
    from .linuxevid import _roles as r; return r(dom)

def _go(url, msg): return RedirectResponse(url + ("&" if "?" in url else "?") + "msg=" + msg.replace(" ", "%20"), 303)

_VIS_ROWS_SQL = {"1=1": "SELECT o.*, a.name AS asset FROM ocr_results o JOIN assets a ON a.id=o.asset_id WHERE o.state!='superseded' AND 1=1 ORDER BY o.id DESC LIMIT ?"}

def _vis_rows(where="1=1", args=(), limit=100):
    vis = {a["id"] for a in q("SELECT id FROM assets")}
    sql = _VIS_ROWS_SQL.get(where)
    if sql is None: raise ValueError(where)
    return [r for r in q(sql, (*args, limit * 5)) if r["asset_id"] in vis][:limit]

@router.get("/ocr")
def r_hub(request: Request, qs: str = "", msg: str = "", u=Depends(user)):
    require(u, *READ)
    res = search(qs) if qs.strip() else []
    rows = _vis_rows(); counts = {}
    for r in rows: counts[r["state"]] = counts.get(r["state"], 0) + 1
    admin = bool(u.get("is_platform_admin"))
    return render(request, "ocr_hub.html", u, eng=engine(), cfg=cfg(), rows=rows, counts=counts, res=res, qs=qs, msg=msg, admin=admin, fts=fts_ok(),
                  builtin=builtin_expectations(), custom=[dict(r, terms=json.loads(r["terms"])) for r in q("SELECT * FROM ocr_expectations ORDER BY key, id")] if admin else [])

@router.get("/ocr/status.json")
def r_status(u=Depends(user)):
    require(u, *READ); e = engine()
    return JSONResponse({"enabled": enabled(), "engine": {k: e[k] for k in ("tesseract", "tesseract_version", "languages", "pdftotext", "pdftoppm", "ocr_ready", "pdf_text_ready", "pdf_scan_ready", "notes")}, "fts5": fts_ok(),
                         "queued": q("SELECT COUNT(*) n FROM ocr_results WHERE state='queued'", one=True)["n"]})

@router.post("/ocr/settings")
async def r_settings(request: Request, u=Depends(user)):
    from . import tenancy as ten
    ten.require_platform(u); f = await request.form(); changed = []
    for k in SETTING_KEYS:
        if k not in f and k != "ocr_enabled": continue
        v = ("on" if f.get("ocr_enabled") else "off") if k == "ocr_enabled" else str(f.get(k) or "").strip()
        if k in ("ocr_max_pages", "ocr_timeout", "ocr_max_mpix", "ocr_dpi", "ocr_psm") and v and not v.isdigit(): return _go("/ocr", f"{k} must be a whole number")
        if k == "ocr_lang" and v and not eng.LANG_RX.match(v): return _go("/ocr", "language must look like eng or eng+deu")
        if k in ("ocr_tesseract_path", "ocr_tessdata_dir") and v and not (os.path.isabs(v) and os.path.exists(v)): return _go("/ocr", f"{k}: that path does not exist")
        if k == "ocr_tesseract_path" and v and not eng._exe(v): return _go("/ocr", "the Tesseract path is not an executable file")
        if (q("SELECT v FROM settings WHERE k=?", (k,), one=True) or {}).get("v") != v: changed.append(k)
        ex("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
    audit(u, "ocr: settings changed " + (", ".join(changed) or "none")); return _go("/ocr", "Saved")

@router.post("/ocr/expectations")
def r_exp(action: str = Form("add"), key: str = Form(""), label: str = Form(""), mode: str = Form("any"), terms: str = Form(""), required: str = Form(""), eid: int = Form(0), u=Depends(user)):
    from . import tenancy as ten
    ten.require_platform(u)
    if action == "delete":
        ex("DELETE FROM ocr_expectations WHERE id=?", (eid,)); audit(u, f"ocr: expectation deleted id={eid}"); return _go("/ocr", "Removed")
    tl = [t.strip() for t in re.split(r"[\n,;]", terms) if t.strip()][:12]
    if not key.strip() or not label.strip() or not tl or mode not in ("all", "any") or any(len(t) < 2 or len(t) > 80 for t in tl): return _go("/ocr", "A key, a label and one to twelve terms (2 to 80 characters) are needed")
    ex("INSERT INTO ocr_expectations(key,label,mode,terms,required,set_by,ts) VALUES(?,?,?,?,?,?,?)", (key.strip()[:80], label.strip()[:120], mode, json.dumps(tl), 1 if required else 0, u["username"], utcnow()))
    audit(u, f"ocr: expectation added key={key.strip()[:40]}"); return _go("/ocr", "Added")

def _read_item(u, iid, write=False):
    it = q("SELECT i.*, r.asset_id, r.domain, r.rule, r.title FROM linux_evid_items i JOIN linux_evid_results r ON r.id=i.result_id WHERE i.id=?", (iid,), one=True)
    if not it: raise HTTPException(404)
    from .stigview import _asset
    _asset(u, it["asset_id"], write); return it

@router.get("/ocr/item/{iid:int}/preview")
def r_preview(iid: int, u=Depends(user)):
    require(u, *READ); it = _read_item(u, iid)
    if (it.get("mime") or "") not in eng.IMAGE_MIME.values() or _purged(iid): raise HTTPException(404)
    try: data = open(it["path"], "rb").read()
    except OSError: raise HTTPException(404)
    if eng.mime_for(eng.sniff(data)) != it["mime"]: raise HTTPException(404)
    return Response(data, media_type=it["mime"], headers={"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'; sandbox", "Cache-Control": "private, max-age=60", "X-Evidence-SHA256": it["sha256"] or ""})

@router.get("/ocr/item/{iid:int}.json")
def r_item_json(iid: int, u=Depends(user)):
    require(u, *READ); it = _read_item(u, iid); o = ocr_info(iid)
    if not o: raise HTTPException(404, "no OCR record for this artifact")
    return JSONResponse({k: o.get(k) for k in ("id", "role", "src_kind", "src_id", "derived_id", "state", "reason", "method", "engine", "engine_version", "lang", "pages", "chars", "mean_conf", "source_sha256", "text_sha256", "mime", "pii", "ts", "done_ts", "text")})

@router.post("/ocr/item/{iid:int}/run")
def r_run(iid: int, u=Depends(user)):
    it = _read_item(u, iid, True); require(u, *_roles(it.get("domain") or "linux"), "Admin")
    src = iid
    o = ocr_info(iid)
    if o and o["role"] == "text": src = o["src_id"]
    if not enabled(): return _go(f"/evidence/{iid}", "OCR is turned off")
    oid = queue_item(src, u["username"], force=True)
    if not oid: return _go(f"/evidence/{iid}", "This artifact cannot be read by OCR")
    audit(u, f"ocr: re-run requested artifact={src} result={oid}")
    if os.environ.get("MMIT_OCR_NO_THREAD") != "1": kick()
    return RedirectResponse(f"/ocr/result/{it['result_id']}?msg=OCR%20queued", 303)

@router.post("/ocr/item/{iid:int}/verify")
def r_verify(iid: int, u=Depends(user)):
    require(u, "ISSO", "Admin"); it = _read_item(u, iid); o = ocr_info(iid)
    if not o: raise HTTPException(404)
    v = verify(o["id"]); tgt = o["derived_id"] or iid
    ev.event(tgt, u["username"], "verify_ok" if v["ok"] else "verify_failed", {"reason": "ocr: " + v["reason"][:200]})
    return _go(f"/evidence/{iid}", ("OCR verified: " if v["ok"] else "OCR VERIFICATION FAILED: ") + v["reason"])

def _result_ctx(u, rid, write=False):
    r = q("SELECT * FROM linux_evid_results WHERE id=?", (rid,), one=True)
    if not r: raise HTTPException(404)
    from .stigview import _asset
    a = _asset(u, r["asset_id"], write); return r, a

@router.get("/ocr/result/{rid:int}")
def r_result(request: Request, rid: int, msg: str = "", u=Depends(user)):
    require(u, *READ); r, a = _result_ctx(u, rid)
    dom = r.get("domain") or "linux"; sup = support_for_result(rid, u["username"], store=True)
    items = [dict(i, ocr=ocr_info(i["id"])) for i in q("SELECT * FROM linux_evid_items WHERE result_id=? AND superseded_by IS NULL AND parent_id IS NULL AND op LIKE 'attachment:%' ORDER BY id", (rid,))]
    prop = ev.ai_proposal(rid); run = q("SELECT * FROM ai_runs WHERE id=?", (prop["ai_run_id"],), one=True) if prop and prop.get("ai_run_id") else None
    from . import aieval
    can_write = bool(u.get("is_platform_admin") or (set(_roles(dom)) | {"Admin"}) & set(u.get("group_list") or []))
    return render(request, "ocr_result.html", u, r=r, a=a, items=items, sup=sup, prop=prop, run=run, cites=json.loads(run["citations"] or "[]") if run else [], ai_on=aieval.on(), label=ev.label(rid), msg=msg,
                  page=le_page(dom), can_write=can_write, eng=engine(), fresh_note=(not enabled()))

def le_page(dom): return {"network": "/network-evidence", "windows": "/windows-evidence"}.get(dom, "/linux-evidence")

@router.get("/ocr/result/{rid:int}/support.json")
def r_support_json(rid: int, u=Depends(user)):
    require(u, *READ); _result_ctx(u, rid); return JSONResponse(support_for_result(rid, u["username"], store=False))

@router.post("/ocr/result/{rid:int}/upload")
async def r_upload(rid: int, file: UploadFile = File(None), u=Depends(user)):
    r, a = _result_ctx(u, rid, True); dom = r.get("domain") or "linux"; require(u, *_roles(dom), "Admin")
    if file is None or not file.filename: return _go(f"/ocr/result/{rid}", "Choose a file")
    if not file.filename.lower().endswith(UPLOAD_EXT): return _go(f"/ocr/result/{rid}", "Upload an image (PNG, JPEG, GIF, BMP, TIFF, WebP), a PDF or a text file")
    from ..security import read_upload_limited
    data = await read_upload_limited(file, max_bytes=32 * 1024 * 1024)
    if eng.sniff(data, file.filename) == "unknown": return _go(f"/ocr/result/{rid}", "That file is not a recognisable image, PDF or text file")
    iid = ev.store_upload(rid, r["asset_id"], file.filename, data, u["username"])
    audit(u, f"ocr: evidence file uploaded artifact={iid} result={rid} asset={r['asset_id']} sha={sha(data)[:12]}")
    if enabled() and os.environ.get("MMIT_OCR_NO_THREAD") != "1": kick()
    return _go(f"/ocr/result/{rid}", "Stored and hashed" + (": text extraction is running" if enabled() else ""))

@router.get("/ocr/stv/{aid:int}/{pk:int}")
def r_stv(request: Request, aid: int, pk: int, msg: str = "", u=Depends(user)):
    require(u, *READ)
    from .stigview import _asset
    a = _asset(u, aid, False); c = q("SELECT * FROM fw_controls WHERE id=?", (pk,), one=True)
    if not c: raise HTTPException(404)
    sup = support_for_stv(aid, pk, u["username"], store=True)
    rows = [r for r in q("SELECT * FROM ocr_results WHERE src_kind='stv' AND asset_id=? AND control_pk=? AND state!='superseded' ORDER BY id", (aid, pk))]
    texts = {r["id"]: (q("SELECT text FROM ocr_text WHERE ocr_id=?", (r["id"],), one=True) or {}).get("text") or "" for r in rows}
    return render(request, "ocr_stv.html", u, a=a, c=c, sup=sup, rows=rows, texts=texts, msg=msg)

@router.post("/ocr/stv/{aid:int}/{pk:int}/run")
def r_stv_run(aid: int, pk: int, u=Depends(user)):
    from .stigview import _asset, EDIT
    require(u, *EDIT); _asset(u, aid, True); n = 0
    for r in q("SELECT id FROM stv_artifacts WHERE asset_id=? AND control_pk=? AND kind='file'", (aid, pk)):
        if queue_stv(r["id"], u["username"], force=True): n += 1
    if n and os.environ.get("MMIT_OCR_NO_THREAD") != "1": kick()
    audit(u, f"ocr: stv re-run asset={aid} control={pk} files={n}"); return _go(f"/ocr/stv/{aid}/{pk}", f"{n} file(s) queued")


# ── Pillar 163: Document OCR Pipeline & Evidence Verification Hygiene ───────
def audit_ocr_pipeline_integrity() -> dict:
    from ..db import q as _q

    findings = []
    try:
        results = _q("SELECT id, src_kind, src_id, state, reason FROM ocr_results")
    except Exception:
        results = []
    try:
        support = _q("SELECT id, subject_kind, subject_ref, inputs_sha256, verdict FROM ocr_support")
    except Exception:
        support = []

    failed_jobs = [r for r in results if str(r.get("state") or "").lower() in ("failed", "error")]
    pending_jobs = [r for r in results if str(r.get("state") or "").lower() in ("pending", "queued")]
    failed_verdicts = [s for s in support if str(s.get("verdict") or "").lower() in ("fail", "failed", "mismatch", "invalid")]
    missing_hashes = [s for s in support if not str(s.get("inputs_sha256") or "").strip()]

    if failed_verdicts:
        findings.append({
            "id": "OCR-001", "severity": "high",
            "title": f"{len(failed_verdicts)} OCR evidence verification checks returned fail/mismatch",
            "detail": f"Subjects: {', '.join(str(s.get('subject_ref') or s.get('id')) for s in failed_verdicts[:5])}",
            "recommendation": "Re-verify mismatched OCR evidence artifacts manually before audit submission.",
        })
    if failed_jobs:
        findings.append({
            "id": "OCR-002", "severity": "high",
            "title": f"{len(failed_jobs)} document OCR extraction jobs failed",
            "detail": f"Sources: {', '.join(str(r.get('src_kind')) + ':' + str(r.get('src_id')) for r in failed_jobs[:5])}",
            "recommendation": "Inspect unreadable PDFs/images and re-run OCR extraction.",
        })
    if missing_hashes:
        findings.append({
            "id": "OCR-003", "severity": "medium",
            "title": f"{len(missing_hashes)} OCR support records lack SHA-256 input custody hashes",
            "detail": f"Support IDs: {', '.join(str(s.get('id')) for s in missing_hashes[:5])}",
            "recommendation": "Record inputs_sha256 on every OCR evidence check for chain-of-custody integrity.",
        })
    if pending_jobs:
        findings.append({
            "id": "OCR-004", "severity": "low",
            "title": f"{len(pending_jobs)} OCR extraction jobs remain pending/queued",
            "detail": "Backlogged OCR jobs delay automated evidence classification.",
            "recommendation": "Verify OCR worker health and drain queued extraction jobs.",
        })

    pen = sum({"critical": 25, "high": 15, "medium": 8, "low": 4}.get(f["severity"], 0) for f in findings)
    score = max(0, 100 - pen)
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    return {
        "pillar": "ocr_pipeline_integrity",
        "title": "Document OCR Pipeline & Evidence Verification Hygiene",
        "framework": "NIST AU-9 / SOC 2 CC7.2 / Evidence Integrity",
        "score": score, "grade": grade,
        "summary": {
            "ocr_results_total": len(results),
            "failed_ocr_jobs": len(failed_jobs),
            "pending_ocr_jobs": len(pending_jobs),
            "support_checks_total": len(support),
            "failed_verdicts": len(failed_verdicts),
            "missing_input_hashes": len(missing_hashes),
        },
        "findings": findings,
        "finding_count": len(findings),
    }


def _render_ocr_pipeline_integrity_md(res: dict) -> str:
    lines = [
        f"# {res['title']}",
        f"- **Score:** {res['score']}/100 (Grade {res['grade']})",
        f"- **Framework:** {res['framework']}",
        "", "## Summary",
    ]
    for k, v in res.get("summary", {}).items():
        lines.append(f"- **{k}:** {v}")
    lines.append("")
    lines.append("## Findings")
    if not res["findings"]:
        lines.append("- None. OCR pipeline and evidence verification records are clean.")
    for f in res["findings"]:
        lines.append(f"- **[{f['severity'].upper()}] {f['id']}** — {f['title']}: {f['detail']} *(Action: {f['recommendation']})*")
    return "\n".join(lines) + "\n"


@router.get("/api/v1/compliance/ocr-pipeline-integrity-audit")
def api_ocr_pipeline_integrity_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    res = audit_ocr_pipeline_integrity()
    if format.lower() in ("md", "markdown"):
        return PlainTextResponse(_render_ocr_pipeline_integrity_md(res), media_type="text/markdown")
    return JSONResponse(res)

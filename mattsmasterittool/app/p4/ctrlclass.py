"""Control classification (B-08): every control is class A (a rule decides), B (AI may propose, a person signs) or C (manual, guided capture), with a
state (decides / partial / none) saying what MMIT does today. Keyed by (framework key, ctrl_id) so re-imports keep the class. Precedence: user > seed > registry
> import > cues. State is recomputed from the registries (never trusted from a file): the seed value is only a floor. Offline: bundled CSV seeds + word cues."""
from __future__ import annotations
import csv, hashlib, io, json, os, re
from collections import namedtuple
from fastapi import APIRouter, Request, Depends, HTTPException, Form
from fastapi.responses import HTMLResponse, RedirectResponse, Response, JSONResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit
from . import tenancy as ten

router = APIRouter()
HERE = os.path.dirname(__file__)
SEED_DIR = os.path.join(HERE, "data", "class_seed")
SEEDS = ("linux-class-seed.csv", "network-class-seed.csv")
READ = ("Auditor", "ISSO", "Network", "Server")
CLASSES = ("A", "B", "C")
STATES = ("decides", "partial", "none")
BASES = {"A": ("command", "config", "param_or_probe"), "B": ("image_review", "text_review"), "C": ("personnel", "physical_or_process")}
EVIDENCE_KIND = {"config": "config", "param_or_probe": "api", "command": "command", "text_review": "document", "image_review": "image", "physical_or_process": "attestation", "personnel": "attestation"}
LABEL = {"A": "Automatable", "B": "AI-assisted, human signs", "C": "Manual, guided capture"}
RANK = {"user": 5, "seed": 4, "registry": 3, "import": 2, "cues": 1}
Result = namedtuple("Result", "cls basis evidence_kind state source reason recipe_id")

SCHEMA = """
CREATE TABLE IF NOT EXISTS control_class(id INTEGER PRIMARY KEY, framework_key TEXT NOT NULL, ctrl_id TEXT NOT NULL, class TEXT NOT NULL CHECK(class IN ('A','B','C')),
  basis TEXT NOT NULL, evidence_kind TEXT, recipe_id TEXT, topic TEXT, state TEXT NOT NULL DEFAULT 'none' CHECK(state IN ('decides','partial','none')),
  base_state TEXT, source TEXT NOT NULL, reason TEXT, ai_disabled INTEGER NOT NULL DEFAULT 0, set_by TEXT, set_ts TEXT, reviewed_by TEXT, reviewed_ts TEXT,
  UNIQUE(framework_key, ctrl_id));
CREATE INDEX IF NOT EXISTS ix_cc_fw ON control_class(framework_key, class, state);
CREATE TABLE IF NOT EXISTS control_class_hist(id INTEGER PRIMARY KEY, framework_key TEXT, ctrl_id TEXT, old_class TEXT, new_class TEXT, old_state TEXT, new_state TEXT,
  source TEXT, reason TEXT, who TEXT, ts TEXT);
CREATE TABLE IF NOT EXISTS class_seed_load(id INTEGER PRIMARY KEY, file TEXT, sha256 TEXT, rows INTEGER, matched INTEGER, unmatched INTEGER, who TEXT, ts TEXT, UNIQUE(file, sha256));
"""

def migrate():
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(control_class)")}
        if have and "base_state" not in have: c.execute("ALTER TABLE control_class ADD COLUMN base_state TEXT")

def slug(s): return re.sub(r"\W+", "_", (s or "").lower()).strip("_")

# ---------------- cues ----------------
_CUES = None
def cues():
    global _CUES
    if _CUES is None:
        with open(os.path.join(HERE, "data", "class_cues.json"), encoding="utf-8") as fh: raw = json.load(fh)
        _CUES = {k: [re.compile(p, re.I | re.M) for p in v] for k, v in raw.items() if isinstance(v, list)}
    return _CUES

def _hit(group, text): return any(rx.search(text) for rx in cues()[group])

# ---------------- registries ----------------
_NET = None
def _net_index():
    global _NET
    if _NET is None:
        from ..compliance import net_proofs as npf
        _NET = {}
        for r in npf.inventory(): _NET[(slug(r["stig"]), r["rule_id"])] = r
    return _NET

def _longest(slugs, key):
    c = [s for s in slugs if s in (key or "")]
    return max(c, key=len) if c else None

def registry_info(fw, ctrl):
    """What MMIT already has for this control: dict(cls, basis, state, recipe_id, reason) or None. fw: frameworks row, ctrl: fw_controls row."""
    key, ver, cid = fw.get("key") or "", str(fw.get("version") or ""), ctrl.get("ctrl_id")
    try:
        from ..compliance import cischecks
        reg = cischecks.REGISTRY.get((key, ver))
        if reg and cid in reg[1]:
            ck = reg[1][cid]
            if ck.mode == "config": return dict(cls="A", basis="config", state="decides", recipe_id=None, reason="MMIT config check")
            if ck.mode == "semi": return dict(cls="B", basis="text_review", state="partial", recipe_id=None, reason="device facts collected, a person decides")
            return (dict(cls="B", basis="text_review", state="partial", recipe_id=None, reason="evidence collectors exist, a person attests") if ck.collectors
                    else dict(cls="C", basis="physical_or_process", state="none", recipe_id=None, reason="person only, no device data can answer"))
    except Exception: pass
    try:
        if key.startswith("stig:"):
            idx = _net_index(); sl = _longest({s for s, _ in idx}, key)
            r = idx.get((sl, cid)) if sl else None
            if r:
                b = r["plan_bucket"]
                if b == "auto": return dict(cls="A", basis="param_or_probe", state="decides" if r["implemented"] else "partial", recipe_id=r.get("recipe"), reason="network evidence proof")
                if b == "ai": return dict(cls="B", basis="text_review", state="partial", recipe_id=r.get("recipe"), reason="evidence excerpt, optional AI proposal, sign-off")
                return dict(cls="C", basis="physical_or_process", state="partial", recipe_id=r.get("recipe"), reason="evidence upload and attestation")
    except Exception: pass
    try:
        if key.startswith(("ssg:", "cis:")):
            from ..compliance import linux_evidence as le
            p = le.PLANS.get(cid)
            if p:
                b = p.get("bucket")
                if b == "auto": return dict(cls="A", basis="command", state="decides", recipe_id=p.get("id"), reason="Linux evidence plan (LS-02)")
                if b == "ai": return dict(cls="B", basis="text_review", state="partial", recipe_id=p.get("id"), reason="Linux evidence plan, AI proposal, sign-off")
                return dict(cls="C", basis="physical_or_process", state="partial", recipe_id=p.get("id"), reason="Linux evidence plan, attestation")
    except Exception: pass
    try:
        dt = (fw.get("device_type") or "").lower(); vendor = "paloalto" if "palo" in dt else "fortinet" if "forti" in dt else ""
        if vendor and ctrl.get("title"):
            from ..compliance.catalog import plan_for_control
            pl = plan_for_control(vendor, ctrl["title"])
            if pl:
                human = pl.get("human_decision") and not pl.get("allowlisted")
                return dict(cls="C" if human else "B", basis="physical_or_process" if human else "text_review", state="partial", recipe_id=pl.get("id"), reason="manual evidence plan")
    except Exception: pass
    return None

def _best(a, b): return a if STATES.index(a) <= STATES.index(b) else b

# ---------------- auto-classifier (pure) ----------------
def classify(control, framework):
    """Offline classifier. First match wins: registry, import metadata, cues, fallback (never silently A)."""
    control, framework = dict(control), dict(framework)
    reg = registry_info(framework, control)
    if reg: return Result(reg["cls"], reg["basis"], EVIDENCE_KIND[reg["basis"]], reg["state"], "registry", reg["reason"], reg.get("recipe_id"))
    a = (control.get("automated") or "").strip().lower()
    if a in ("oscap", "automated", "auto"):
        return Result("A", "command" if a == "oscap" else "config", "command" if a == "oscap" else "config", "none", "import", "import metadata: automated check", None)
    title = control.get("title") or ""; text = control.get("check_text") or ""; disc = control.get("discussion") or ""
    if not (title.strip() or text.strip()): return Result("B", "text_review", "document", "none", "cues", "unclassified, needs review", None)
    head = title + "\n" + text[:300]; full = head + "\n" + text[300:] + "\n" + disc
    if _hit("C", head):
        basis = "personnel" if _hit("C_personnel", head) else "physical_or_process"
        return Result("C", basis, "attestation", "none", "cues", "word cue in title or start of check text: physical, personnel or procedure", None)
    if _hit("B", head):
        basis = "image_review" if _hit("B_image", head) else "text_review"
        return Result("B", basis, EVIDENCE_KIND[basis], "none", "cues", "word cue in title or start of check text: review, list or documentation", None)
    if _hit("A", head): return Result("A", "param_or_probe", "api", "none", "cues", "word cue in title or start of check text: a set value", None)
    if _hit("stanza", text): return Result("A", "config", "config", "none", "cues", "check text is a command or config stanza", None)
    return Result("B", "text_review", "document", "none", "cues", "no command or config stanza in the check text", None)

# ---------------- writes ----------------
def _hist(c, key, cid, old, new, ostate, nstate, source, reason, who):
    c.execute("INSERT INTO control_class_hist(framework_key,ctrl_id,old_class,new_class,old_state,new_state,source,reason,who,ts) VALUES(?,?,?,?,?,?,?,?,?,?)", (key, cid, old, new, ostate, nstate, source, reason, who, now()))

def upsert(c, key, cid, res, who, base_state=None, topic=None, force=False):
    """Insert or update one control_class row, honouring precedence (a lower source never overwrites a higher one). Returns True when the row changed."""
    row = c.execute("SELECT class, state, source, basis, recipe_id, reason, base_state FROM control_class WHERE framework_key=? AND ctrl_id=?", (key, cid)).fetchone()
    base = base_state or res.state
    state = _best(base, res.state) if base_state else res.state
    if row:
        if base_state is not None and row[6] == base_state and row[2] == res.source: state = row[1]   # same seed claim: keep the recomputed state
        if not force and RANK.get(row[2], 0) > RANK[res.source]: return False
        if not force and RANK.get(row[2], 0) == RANK[res.source] and (row[0], row[3], row[4], row[5], row[6]) == (res.cls, res.basis, res.recipe_id, res.reason, base_state or row[6]) and row[1] == state: return False
        c.execute("UPDATE control_class SET class=?,basis=?,evidence_kind=?,recipe_id=?,topic=COALESCE(?,topic),state=?,base_state=?,source=?,reason=?,set_by=?,set_ts=?,reviewed_by=NULL,reviewed_ts=NULL WHERE framework_key=? AND ctrl_id=?",
                  (res.cls, res.basis, res.evidence_kind, res.recipe_id, topic, state, base_state or row[6], res.source, res.reason, who, now(), key, cid))
        _hist(c, key, cid, row[0], res.cls, row[1], state, res.source, res.reason, who)
    else:
        c.execute("INSERT INTO control_class(framework_key,ctrl_id,class,basis,evidence_kind,recipe_id,topic,state,base_state,source,reason,set_by,set_ts) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                  (key, cid, res.cls, res.basis, res.evidence_kind, res.recipe_id, topic, state, base_state, res.source, res.reason, who, now()))
        _hist(c, key, cid, None, res.cls, None, state, res.source, res.reason, who)
    return True

# ---------------- seed ----------------
def _seed_rows(fname):
    with open(os.path.join(SEED_DIR, fname), newline="", encoding="utf-8") as fh: return list(csv.DictReader(fh))

def _fw_controls(c, fid):
    return {r[0]: r[1] for r in c.execute("SELECT ctrl_id, id FROM fw_controls WHERE framework_id=?", (fid,))}

_LINUX_KEY = re.compile(r"(rhel|red_?hat|rocky|alma|centos|oracle|ol\d|fedora)", re.I)

def _apply_net(c, fw, rows, who):
    sl = {slug(r["stig"]) for r in rows}; best = _longest(sl, fw["key"])
    if not best or not fw["key"].startswith("stig:"): return 0, 0
    have = _fw_controls(c, fw["id"]); m = u_ = 0
    for r in rows:
        if slug(r["stig"]) != best: continue
        if r["rule_id"] not in have: u_ += 1; continue
        res = Result(r["class"], r["basis"], EVIDENCE_KIND.get(r["basis"]), r["state"], "seed", "seed: " + r["source_bucket"], r.get("recipe") or None)
        upsert(c, fw["key"], r["rule_id"], res, who, base_state=r["state"], topic=r.get("topic") or None); m += 1
    return m, u_

def _apply_linux(c, fw, rows, who):
    k = fw["key"]
    if not (k.startswith(("ssg:", "cis:")) and _LINUX_KEY.search(k)): return 0, 0
    have = _fw_controls(c, fw["id"]); m = u_ = 0
    for r in rows:
        if r["rule_short_name"] not in have: u_ += 1; continue
        res = Result(r["class"], r["basis"], EVIDENCE_KIND.get(r["basis"]), r["state"], "seed", "seed: " + (r.get("note") or "")[:200], None)
        upsert(c, k, r["rule_short_name"], res, who, base_state=r["state"]); m += 1
    return m, u_

def _apply_file(c, fname, fws, who):
    rows = _seed_rows(fname); m = 0
    for fw in fws:
        a, _ = (_apply_net if fname.startswith("network") else _apply_linux)(c, fw, rows, who); m += a
    return rows, m

def load_seed(who="system", force=False):
    """Load both bundled seed files into every imported framework. Idempotent by file hash. Returns [(file, rows, matched, unmatched, skipped)]."""
    out = []
    with conn() as c:
        fws = [dict(zip(("id", "key", "version", "device_type"), r)) for r in c.execute("SELECT id, key, version, device_type FROM frameworks")]
        for fname in SEEDS:
            sha = hashlib.sha256(open(os.path.join(SEED_DIR, fname), "rb").read()).hexdigest()
            if not force and c.execute("SELECT 1 FROM class_seed_load WHERE file=? AND sha256=?", (fname, sha)).fetchone(): out.append((fname, 0, 0, 0, True)); continue
            rows, matched = _apply_file(c, fname, fws, who)
            c.execute("INSERT OR REPLACE INTO class_seed_load(file,sha256,rows,matched,unmatched,who,ts) VALUES(?,?,?,?,?,?,?)", (fname, sha, len(rows), matched, max(len(rows) - matched, 0), who, now()))
            out.append((fname, len(rows), matched, max(len(rows) - matched, 0), False))
    return out

def apply_seed_for_framework(fid, who="system"):
    with conn() as c:
        r = c.execute("SELECT id, key, version, device_type FROM frameworks WHERE id=?", (fid,)).fetchone()
        if not r: return 0
        fw = dict(zip(("id", "key", "version", "device_type"), r)); n = 0
        for fname in SEEDS: n += _apply_file(c, fname, [fw], who)[1]
    return n

# ---------------- auto, refresh ----------------
def auto_classify(fid=None, who="system"):
    """Classify controls that have no row yet. Returns (n_classified, n_unclassified_flagged)."""
    n = flagged = 0
    with conn() as c:
        fws = (c.execute("SELECT id, key, name, version, kind, device_type FROM frameworks WHERE id=?", (fid,)).fetchall() if fid else c.execute("SELECT id, key, name, version, kind, device_type FROM frameworks").fetchall())
        for f in fws:
            fw = dict(zip(("id", "key", "name", "version", "kind", "device_type"), f))
            for r in c.execute("SELECT c.* FROM fw_controls c WHERE c.framework_id=? AND NOT EXISTS (SELECT 1 FROM control_class x WHERE x.framework_key=? AND x.ctrl_id=c.ctrl_id)", (fw["id"], fw["key"])).fetchall():
                ctl = dict(zip([d[0] for d in c.execute("SELECT * FROM fw_controls LIMIT 0").description], r))
                res = classify(ctl, fw)
                if upsert(c, fw["key"], ctl["ctrl_id"], res, who):
                    n += 1; flagged += 1 if (res.reason or "").startswith("unclassified") else 0
    return n, flagged

def refresh_state(fid=None, who="system"):
    """Recompute state from the registries. The seed's own value is a floor; a state never rises above what a registry or seed supports."""
    n = 0
    with conn() as c:
        fws = (c.execute("SELECT id, key, name, version, kind, device_type FROM frameworks WHERE id=?", (fid,)).fetchall() if fid else c.execute("SELECT id, key, name, version, kind, device_type FROM frameworks").fetchall())
        for f in fws:
            fw = dict(zip(("id", "key", "name", "version", "kind", "device_type"), f))
            for r in c.execute("SELECT cc.id, cc.ctrl_id, cc.class, cc.state, cc.base_state, cc.source, c.title FROM control_class cc JOIN fw_controls c ON c.framework_id=? AND c.ctrl_id=cc.ctrl_id WHERE cc.framework_key=?", (fw["id"], fw["key"])).fetchall():
                reg = registry_info(fw, {"ctrl_id": r[1], "title": r[6]})
                new = _best(r[4] or "none", reg["state"] if reg else "none")
                if new != r[3]:
                    c.execute("UPDATE control_class SET state=? WHERE id=?", (new, r[0])); _hist(c, fw["key"], r[1], r[2], r[2], r[3], new, "registry", "state recomputed", who); n += 1
    return n

def on_framework_saved(fid):
    """Called after a framework is saved or re-imported. Never raises."""
    try:
        if not q("SELECT 1 FROM sqlite_master WHERE type='table' AND name='control_class'", one=True): return   # first start: built-in frameworks import before this module migrates; tick() catches up
        apply_seed_for_framework(fid); auto_classify(fid); refresh_state(fid)
    except Exception:
        import logging; logging.getLogger("mmit").exception("ctrlclass.on_framework_saved")

def tick():
    try: refresh_state()
    except Exception: pass

def class_map(fid):
    """ctrl_id -> control_class row for one framework (for the library and checklist pages)."""
    f = q("SELECT key FROM frameworks WHERE id=?", (fid,), one=True)
    return {r["ctrl_id"]: dict(r) for r in q("SELECT * FROM control_class WHERE framework_key=?", (f["key"],))} if f else {}

# ---------------- coverage numbers ----------------
SEV = {"cat i": "high", "cat ii": "medium", "cat iii": "low", "high": "high", "medium": "medium", "low": "low"}

def coverage(u, scope="assets", framework="", kind="", vendor="", sev="", org=""):
    """Live numbers for the dashboard. scope=assets counts controls of frameworks assigned to assets the user can see (tenant-scoped); scope=library counts all imported frameworks."""
    plat = bool(u.get("is_platform_admin"))
    if scope == "library" or not scope: scope = "library"
    else: scope = "assets"
    vis = {r["id"]: r for r in q("SELECT id, org_id FROM assets")}
    if org and plat: vis = {k: v for k, v in vis.items() if str(v.get("org_id")) == str(org)}
    per_fw = {}
    for r in q("SELECT asset_id, framework_id FROM asset_frameworks"):
        if r["asset_id"] in vis: per_fw.setdefault(r["framework_id"], set()).add(r["asset_id"])
    fws = [dict(f) for f in q("SELECT id, key, name, version, kind, device_type FROM frameworks ORDER BY name COLLATE NOCASE, version")]
    if framework: fws = [f for f in fws if f["key"] == framework]
    if kind: fws = [f for f in fws if f["kind"] == kind]
    if vendor: fws = [f for f in fws if (f["device_type"] or "") == vendor]
    if scope == "assets": fws = [f for f in fws if f["id"] in per_fw]
    ccm = {}
    for r in q("SELECT framework_key, ctrl_id, class, state, reviewed_by, reason FROM control_class"): ccm[(r["framework_key"], r["ctrl_id"])] = r
    rows = []; tot = dict(controls=0, A=0, B=0, C=0, unclassified=0, decides=0, partial=0, none=0, reviewed=0, checklist_rows=0, realized=0, gap=0, manual=0)
    burden = _burden(per_fw) if scope == "assets" else None
    for f in fws:
        t = dict(controls=0, A=0, B=0, C=0, unclassified=0, decides=0, partial=0, none=0, reviewed=0)
        n_assets = len(per_fw.get(f["id"], ())) if scope == "assets" else 0
        for c in q("SELECT id, ctrl_id, severity FROM fw_controls WHERE framework_id=?", (f["id"],)):
            if sev and SEV.get((c["severity"] or "").lower()) != sev: continue
            cc = ccm.get((f["key"], c["ctrl_id"])); t["controls"] += 1
            if not cc or (cc["reason"] or "").startswith("unclassified"): t["unclassified"] += 1; continue
            t[cc["class"]] += 1; t[cc["state"]] += 1; t["reviewed"] += 1 if cc["reviewed_by"] else 0
            if cc["class"] == "A" and cc["state"] == "decides": tot["realized"] += 1
            if cc["class"] == "A" and cc["state"] != "decides": tot["gap"] += 1
            if burden is not None and cc["class"] in ("B", "C"):
                tot["manual"] += sum(1 for a in per_fw.get(f["id"], ()) if (a, c["id"]) not in burden)
        tot["checklist_rows"] += t["controls"] * n_assets
        for k in t: tot[k] += t[k]
        t.update(framework=f["name"], key=f["key"], version=f["version"], vendor=f["device_type"] or "", kind=f["kind"], assets=n_assets if scope == "assets" else None,
                 reviewed_pct=round(100 * t["reviewed"] / max(t["controls"] - t["unclassified"], 1)) if t["controls"] - t["unclassified"] else 0)
        rows.append(t)
    rows.sort(key=lambda r: (r["framework"].lower(), r["version"] or ""))
    pct = lambda n: round(100 * n / tot["controls"], 1) if tot["controls"] else 0.0
    tiles = dict(controls=tot["controls"], pct_a=pct(tot["A"]), pct_b=pct(tot["B"]), pct_c=pct(tot["C"]), pct_unclassified=pct(tot["unclassified"]), realized=pct(tot["realized"]),
                 gap=tot["gap"], manual_burden=tot["manual"] if burden is not None else None, checklist_rows=tot["checklist_rows"] if scope == "assets" else None)
    return dict(scope=scope, tiles=tiles, rows=rows, totals=tot)

def coverage_rows(org_id):
    """Per control in scope for one organisation (frameworks assigned to its assets): framework, control, class, state, reviewed. For the audit package (coverage/coverage.csv)."""
    ccm = {(r["framework_key"], r["ctrl_id"]): r for r in q("SELECT framework_key, ctrl_id, class, state, reviewed_by FROM control_class")}
    out = []
    for f in q("SELECT DISTINCT f.id, f.key FROM frameworks f JOIN asset_frameworks x ON x.framework_id=f.id JOIN assets a ON a.id=x.asset_id WHERE a.org_id=? ORDER BY f.key", (org_id,)):
        for c in q("SELECT ctrl_id FROM fw_controls WHERE framework_id=? ORDER BY ctrl_id", (f["id"],)):
            cc = ccm.get((f["key"], c["ctrl_id"]))
            out.append(dict(framework=f["key"], control=c["ctrl_id"], cls=cc["class"] if cc else "unclassified", state=cc["state"] if cc else "", reviewed="yes" if cc and cc["reviewed_by"] else "no"))
    return out

def _burden(per_fw):
    """(asset_id, control_pk) pairs that already have a valid attestation or evidence newer than a year."""
    ok = set(); today = now()[:10]
    assets = {a for s in per_fw.values() for a in s}
    for r in q("SELECT asset_id, control_pk, expires FROM cis_attest WHERE state='signed'"):
        if r["asset_id"] in assets and (not r["expires"] or str(r["expires"])[:10] >= today): ok.add((r["asset_id"], r["control_pk"]))
    import datetime as dt
    cut = (dt.datetime.now() - dt.timedelta(days=365)).strftime("%Y-%m-%d")
    for r in q("SELECT asset_id, control_pk, ts FROM stv_artifacts WHERE control_pk>0 AND kind!='config:raw'"):
        if r["asset_id"] in assets and str(r["ts"] or "")[:10] >= cut: ok.add((r["asset_id"], r["control_pk"]))
    return ok

def worklist(u, **kw):
    """Class A controls MMIT does not decide yet, highest severity first, then by assets affected."""
    plat = bool(u.get("is_platform_admin")); vis = {r["id"] for r in q("SELECT id FROM assets")}
    per = {}
    for r in q("SELECT asset_id, framework_id FROM asset_frameworks"):
        if r["asset_id"] in vis: per.setdefault(r["framework_id"], set()).add(r["asset_id"])
    order = {"high": 0, "medium": 1, "low": 2}; out = []
    for r in q("SELECT f.id AS fid, f.name, f.key, f.version, c.ctrl_id, c.vuln_id, c.severity, c.title, cc.state, cc.basis, cc.recipe_id, cc.reason FROM control_class cc JOIN frameworks f ON f.key=cc.framework_key JOIN fw_controls c ON c.framework_id=f.id AND c.ctrl_id=cc.ctrl_id WHERE cc.class='A' AND cc.state IN ('partial','none')"):
        n = len(per.get(r["fid"], ()))
        if kw.get("scope", "assets") == "assets" and not n: continue
        out.append(dict(r, assets=n, sevn=order.get(SEV.get((r["severity"] or "").lower(), ""), 3)))
    out.sort(key=lambda r: (r["sevn"], -r["assets"], r["name"].lower(), r["ctrl_id"]))
    return out

# ---------------- chart ----------------
def stack_svg(rows):
    """Inline SVG stacked bar per framework (A, B, C, unclassified). Segments carry their letter so colour is never the only signal; a data table sits beside it."""
    import html
    rows = [r for r in rows if r["controls"]][:20]
    if not rows: return ""
    col = {"A": "#2e7d32", "B": "#1565c0", "C": "#6d4c41", "U": "#9e9e9e"}; H = 26 * len(rows) + 10
    out = [f'<svg class="chart" viewBox="0 0 640 {H}" role="img" aria-label="Control classes per framework: A, B, C and unclassified">']
    for i, r in enumerate(rows):
        y = 5 + i * 26; x = 200.0; out.append(f'<text x="195" y="{y + 15}" text-anchor="end" class="cl">{html.escape(r["framework"])[:30]}</text>')
        for k, n in (("A", r["A"]), ("B", r["B"]), ("C", r["C"]), ("U", r["unclassified"])):
            w = 420.0 * n / r["controls"]
            if w <= 0: continue
            out.append(f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="20" fill="{col[k]}"><title>{k}: {n}</title></rect>')
            if w >= 16: out.append(f'<text x="{x + w / 2:.1f}" y="{y + 14}" text-anchor="middle" fill="#fff" class="cl">{"?" if k == "U" else k}</text>')
            x += w
    return "".join(out) + "</svg>"

# ---------------- routes ----------------
def _fmt_rows(data):
    hdr = ["Framework", "Version", "Vendor", "Kind", "Controls", "A", "B", "C", "Unclassified", "Decides", "Partial", "None", "Reviewed %"]
    return hdr, [[r["framework"], r["version"] or "", r["vendor"], r["kind"], r["controls"], r["A"], r["B"], r["C"], r["unclassified"], r["decides"], r["partial"], r["none"], r["reviewed_pct"]] for r in data["rows"]]

def _q(scope, framework, kind, vendor, sev, org): return dict(scope=scope, framework=framework, kind=kind, vendor=vendor, sev=sev, org=org)

@router.get("/compliance/coverage", response_class=HTMLResponse)
def page(request: Request, scope: str = "assets", framework: str = "", kind: str = "", vendor: str = "", sev: str = "", org: str = "", msg: str = "", u=Depends(user)):
    require(u, *READ)
    d = coverage(u, scope, framework, kind, vendor, sev, org)
    fws = q("SELECT id, key, name, version, kind, device_type FROM frameworks ORDER BY name COLLATE NOCASE, version")
    vendors = sorted({f["device_type"] for f in fws if f["device_type"]})
    return render(request, "coverage.html", u, d=d, f=_q(scope, framework, kind, vendor, sev, org), fws=fws, vendors=vendors, kinds=["cis", "fips", "nist", "ssg", "stig"],
                  plat=bool(u.get("is_platform_admin")), msg=msg, labels=LABEL, chart=stack_svg(d["rows"]), loads=q("SELECT * FROM class_seed_load ORDER BY id DESC LIMIT 5"))

@router.get("/compliance/coverage.json")
def coverage_json(scope: str = "assets", framework: str = "", kind: str = "", vendor: str = "", sev: str = "", org: str = "", u=Depends(user)):
    require(u, *READ); return JSONResponse(coverage(u, scope, framework, kind, vendor, sev, org))

@router.get("/compliance/coverage.csv")
def coverage_csv(scope: str = "assets", framework: str = "", kind: str = "", vendor: str = "", sev: str = "", org: str = "", u=Depends(user)):
    require(u, *READ); hdr, rows = _fmt_rows(coverage(u, scope, framework, kind, vendor, sev, org))
    buf = io.StringIO(); w = csv.writer(buf); w.writerow(hdr); w.writerows(rows)
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="control-coverage.csv"'})

@router.get("/compliance/coverage.xlsx")
def coverage_xlsx(scope: str = "assets", framework: str = "", kind: str = "", vendor: str = "", sev: str = "", org: str = "", u=Depends(user)):
    require(u, *READ); hdr, rows = _fmt_rows(coverage(u, scope, framework, kind, vendor, sev, org))
    from openpyxl import Workbook
    wb = Workbook(); ws = wb.active; ws.title = "Coverage"; ws.append(hdr)
    for r in rows: ws.append(r)
    b = io.BytesIO(); wb.save(b)
    return Response(b.getvalue(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": 'attachment; filename="control-coverage.xlsx"'})

@router.get("/compliance/coverage/worklist.csv")
def wl_csv(scope: str = "assets", u=Depends(user)):
    require(u, *READ); buf = io.StringIO(); w = csv.writer(buf)
    w.writerow(["Framework", "Version", "Control", "Severity", "State", "Basis", "Recipe", "Assets affected", "Reason"])
    for r in worklist(u, scope=scope): w.writerow([r["name"], r["version"] or "", r["ctrl_id"], r["severity"] or "", r["state"], r["basis"], r["recipe_id"] or "", r["assets"], r["reason"] or ""])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="coverage-worklist.csv"'})

def _go(url, msg): return RedirectResponse(f"{url}{'&' if '?' in url else '?'}msg={msg}", status_code=303)

@router.post("/compliance/coverage/seed")
def r_seed(u=Depends(user)):
    ten.require_platform(u); out = load_seed(u["username"]); refresh_state(who=u["username"])
    for f, rows, m, un, skipped in out: audit(u, f"classify: seed loaded file={f} sha={_sha8(f)} matched={m} unmatched={un}" + (" skipped=unchanged" if skipped else ""))
    return _go("/compliance/coverage", "Seed loaded: " + ", ".join(f"{f} {m} matched, {un} unmatched" + (" (unchanged)" if s else "") for f, r, m, un, s in out))

def _sha8(f): return hashlib.sha256(open(os.path.join(SEED_DIR, f), "rb").read()).hexdigest()[:8]

@router.post("/compliance/coverage/auto")
def r_auto(framework_id: int = Form(0), u=Depends(user)):
    ten.require_platform(u)
    if framework_id and not q("SELECT 1 FROM frameworks WHERE id=?", (framework_id,), one=True): raise HTTPException(404)
    n, fl = auto_classify(framework_id or None, u["username"]); refresh_state(framework_id or None, u["username"])
    k = (q("SELECT key FROM frameworks WHERE id=?", (framework_id,), one=True) or {}).get("key", "all") if framework_id else "all"
    audit(u, f"classify: auto framework={k} n={n} unclassified={fl}")
    return _go("/compliance/coverage", f"Classified {n} controls ({fl} flagged unclassified)")

@router.post("/library/{fid}/classify")
async def r_classify(fid: int, request: Request, u=Depends(user)):
    ten.require_platform(u); f = q("SELECT key FROM frameworks WHERE id=?", (fid,), one=True)
    if not f: raise HTTPException(404)
    form = await request.form(); cls = (form.get("class") or "").upper(); basis = form.get("basis") or ""; reason = (form.get("reason") or "").strip()[:300]
    ids = [x for x in form.getlist("ctrl_ids") if x]
    if cls not in CLASSES or basis not in BASES[cls]: raise HTTPException(400, "class and a basis that belongs to it are required")
    if not reason: raise HTTPException(400, "a reason is required")
    if not ids: return _go(f"/library/{fid}", "Select at least one control")
    ai_off = 1 if form.get("ai_disabled") else 0; n = 0
    with conn() as c:
        have = _fw_controls(c, fid)
        for cid in ids:
            if cid not in have: continue
            old = c.execute("SELECT class, state FROM control_class WHERE framework_key=? AND ctrl_id=?", (f["key"], cid)).fetchone()
            res = Result(cls, basis, EVIDENCE_KIND[basis], old[1] if old else "none", "user", reason, None)
            upsert(c, f["key"], cid, res, u["username"], force=True)
            c.execute("UPDATE control_class SET ai_disabled=? WHERE framework_key=? AND ctrl_id=?", (ai_off, f["key"], cid)); n += 1
            if len(ids) == 1: audit_line = f"classify: set {f['key']} {cid} {old[0] if old else '-'}->{cls} source=user reason={reason}"
    if n == 1 and len(ids) == 1: audit(u, audit_line)
    else: audit(u, f"classify: bulk {f['key']} n={n} class={cls}")
    refresh_state(fid, u["username"])
    return _go(f"/library/{fid}", f"Classified {n} controls as {cls}")

@router.post("/library/{fid}/classes/reviewed")
def r_reviewed(fid: int, u=Depends(user)):
    ten.require_platform(u); f = q("SELECT key FROM frameworks WHERE id=?", (fid,), one=True)
    if not f: raise HTTPException(404)
    ex("UPDATE control_class SET reviewed_by=?, reviewed_ts=? WHERE framework_key=?", (u["username"], now(), f["key"]))
    audit(u, f"classify: reviewed framework={f['key']}")
    return _go(f"/library/{fid}", "Classes marked reviewed")


# ── Pillar 126: Control Classification & Inheritance Governance Hygiene ───────

def audit_control_classification_hygiene(*, top_n: int = 25) -> dict:
    """Audit control_class for controls with state='none' (unmapped evidence), missing reason, or unattributed set_by."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        rows = [dict(r) for r in q("SELECT id, framework_key, ctrl_id, class, state, reason, set_by FROM control_class LIMIT 500")]
    except Exception:
        rows = []
    unmapped = [r for r in rows if (r.get("state") or "").lower() == "none"]
    no_reason = [r for r in rows if not (r.get("reason") or "").strip()]
    unattributed = [r for r in rows if not (r.get("set_by") or "").strip()]
    findings = []
    for r in unmapped[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "control_classification_unmapped_evidence",
            "ctrl_id": r.get("ctrl_id"),
            "detail": f"Control {r.get('framework_key')}:{r.get('ctrl_id')} (class {r.get('class')}) has evidence state='none'.",
        })
    for r in no_reason[:top_n]:
        findings.append({
            "severity": "low",
            "category": "control_classification_missing_reason",
            "ctrl_id": r.get("ctrl_id"),
            "detail": f"Control {r.get('framework_key')}:{r.get('ctrl_id')} has no classification rationale recorded.",
        })
    for r in unattributed[:top_n]:
        findings.append({
            "severity": "low",
            "category": "control_classification_unattributed",
            "ctrl_id": r.get("ctrl_id"),
            "detail": f"Control {r.get('framework_key')}:{r.get('ctrl_id')} has no set_by actor recorded.",
        })
    score = 100
    score -= min(45, len(unmapped) * 15)
    score -= min(30, len(no_reason) * 10)
    score -= min(25, len(unattributed) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.control_classification_hygiene.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_classifications": len(rows),
            "unmapped_controls": len(unmapped),
            "missing_reason": len(no_reason),
            "unattributed_controls": len(unattributed),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/control-classification-hygiene-audit")
def api_control_classification_hygiene_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_control_classification_hygiene(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Control Classification & Inheritance Governance Hygiene ({data['grade']} / {data['score']})",
            f"- Controls: {sm['total_classifications']} | Unmapped: {sm['unmapped_controls']} | Missing Reason: {sm['missing_reason']} | Unattributed: {sm['unattributed_controls']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)

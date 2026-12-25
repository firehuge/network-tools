"""NIST CSF 2.0 crosswalk (B-22): roll SP 800-53 results up into CSF Functions, Categories and Subcategories, with current and target profiles.

Bundled: the CSF 2.0 Function and Category structure only (NIST, public domain). The Subcategories and the informative references (the 800-53 crosswalk) are imported by the
administrator from NIST's published download; the importer matches columns by header name and shows a preview first, because the exact layout of that download is not fixed
by this code. Rules and layout: docs/compliance/specs/SPEC-B22-csf-crosswalk.md."""
import re, io, csv, json, os, hashlib, zipfile, secrets
from collections import defaultdict
from fastapi import APIRouter, Request, Depends, HTTPException, Form, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse
from ..db import q, ex, now, conn
from ..main import user, render, audit

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS csf_elements(id TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('function','category','subcategory')), parent TEXT, title TEXT, text TEXT, csf_version TEXT NOT NULL DEFAULT '2.0', source TEXT);
CREATE TABLE IF NOT EXISTS csf_xref(csf_id TEXT NOT NULL, ref_doc TEXT NOT NULL, ref_id TEXT NOT NULL, rel TEXT, source_sha TEXT NOT NULL, PRIMARY KEY(csf_id, ref_doc, ref_id));
CREATE INDEX IF NOT EXISTS ix_xref_ref ON csf_xref(ref_id);
CREATE TABLE IF NOT EXISTS csf_import(id INTEGER PRIMARY KEY, fname TEXT, sha256 TEXT UNIQUE, kind TEXT, rows INTEGER, who TEXT, ts TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS csf_profile(org_id INTEGER, csf_id TEXT, current_state TEXT, target_state TEXT, tier TEXT, note TEXT, updated_by TEXT, updated_ts TEXT, PRIMARY KEY(org_id, csf_id));
"""
READ = ("ISSO", "Auditor", "Network", "Server")
SEED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "csf2_structure.json")
FN = {"GV": "Govern", "ID": "Identify", "PR": "Protect", "DE": "Detect", "RS": "Respond", "RC": "Recover"}
SUB_RX = re.compile(r"^[A-Z]{2}\.[A-Z]{2}-\d{2}$"); CAT_RX = re.compile(r"^[A-Z]{2}\.[A-Z]{2}$")
HEAD_RX = re.compile(r"^\s*([A-Z]{2})(?:\.([A-Z]{2})(?:-(\d{2}))?)?(?![A-Za-z0-9-]|\.[A-Za-z0-9])")
STATES = ("satisfied", "partial", "not satisfied", "unknown", "n/a")
LABELS = STATES + ("no mapping",)
TIERS = ("1", "2", "3", "4")
STATUS_OF = {"NotAFinding": "pass", "Open": "fail", "Not_Applicable": "na"}
SIGNABLE = ("NotAFinding", "Open", "Not_Applicable")
MAX_UPLOAD = 32 * 1024 * 1024
SYN = {
    "csf": ("focal document element", "element identifier", "csf element", "csf", "csf id", "csf subcategory", "subcategory", "framework element", "focal element", "csf 2 0"),
    "doc": ("doc", "reference document", "document", "reference doc", "ref doc", "source", "reference name", "reference document name"),
    "ref": ("ref", "reference document element", "reference element identifier", "reference element", "reference id", "reference identifier", "control id", "control", "requirement", "ref id"),
    "rel": ("relationship", "rel", "relation"),
    "text": ("element text", "focal document element description", "csf text", "subcategory description", "description", "text"),
    "title": ("element title", "title", "name"),
}
FIELDS = ("csf", "ref", "doc", "rel", "text", "title")

def _stage_dir():
    d = os.path.join(os.environ.get("DATA_DIR", "data"), "csf_stage"); os.makedirs(d, exist_ok=True); return d

def audit_sys(msg):
    try: ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", msg))
    except Exception: pass

# ---------------- structure seed ----------------
def load_seed():
    try: d = json.load(open(SEED))
    except Exception: return 0
    n = 0
    for k, v in (d.get("functions") or {}).items():
        ex("INSERT INTO csf_elements(id,kind,parent,title,csf_version,source) VALUES(?,'function',NULL,?,?, 'bundled') ON CONFLICT(id) DO UPDATE SET title=excluded.title", (k, v, d.get("csf_version", "2.0"))); n += 1
    for k, v in (d.get("categories") or {}).items():
        ex("INSERT INTO csf_elements(id,kind,parent,title,csf_version,source) VALUES(?,'category',?,?,?, 'bundled') ON CONFLICT(id) DO UPDATE SET title=excluded.title", (k, k[:2], v, d.get("csf_version", "2.0"))); n += 1
    return n

def migrate(): load_seed()

# ---------------- identifiers ----------------
def csf_kind(cell):
    """('function'|'category'|'subcategory', id) from a cell such as 'GV.OC-01' or 'GV.OC-01: text...'; None when it is not a valid CSF 2.0 identifier."""
    m = HEAD_RX.match(str(cell or ""))
    if not m or m.group(1) not in FN: return None
    if m.group(3): return "subcategory", f"{m.group(1)}.{m.group(2)}-{m.group(3)}"
    if m.group(2): return "category", f"{m.group(1)}.{m.group(2)}"
    return "function", m.group(1)

CTRL_RX = re.compile(r"^([A-Za-z]{2})-(\d{1,2})(?:\s*\(\s*(\d{1,2})\s*\))?$")
def ctrl(s):
    """Normalised SP 800-53 id: 'ac-02 (01)' -> 'AC-2(1)'; '' when it is not one."""
    m = CTRL_RX.match(str(s or "").strip())
    return "" if not m else f"{m.group(1).upper()}-{int(m.group(2))}" + (f"({int(m.group(3))})" if m.group(3) else "")

def base(c): return c.split("(")[0]

def _norm(h): return re.sub(r"[^a-z0-9]+", " ", str(h or "").lower()).strip()

def detect(headers):
    """{field: header} by exact (normalised) header name; first synonym in the list wins."""
    nh = {_norm(h): h for h in headers if h}
    out = {}
    for f in FIELDS:
        for s in SYN[f]:
            if s in nh and nh[s] not in out.values(): out[f] = nh[s]; break
    return out

# ---------------- readers ----------------
def _json_tables(obj):
    rows = []
    def pick(n, f):
        for k, v in n.items():
            if (_norm(k) in SYN[f] or (f == "csf" and _norm(k) in ("id", "identifier"))) and isinstance(v, (str, int, float)) and str(v).strip(): return str(v).strip()
        return ""
    def refs_of(v, doc=""):
        if isinstance(v, str): yield doc, v, ""
        elif isinstance(v, list):
            for i in v: yield from refs_of(i, doc)
        elif isinstance(v, dict):
            d = pick(v, "doc") or doc; r = pick(v, "ref")
            if r: yield d, r, pick(v, "rel")
            for k, x in v.items():
                if isinstance(x, (list, dict)): yield from refs_of(x, k if not d else d)
    def walk(n):
        if isinstance(n, list):
            for i in n: walk(i)
        elif isinstance(n, dict):
            cid = pick(n, "csf")
            if cid and csf_kind(cid):
                text, title = pick(n, "text"), pick(n, "title"); got = False
                direct = pick(n, "ref")
                if direct: rows.append(dict(csf=cid, text=text, title=title, doc=pick(n, "doc"), ref=direct, rel=pick(n, "rel"))); got = True
                for k, v in n.items():
                    if "ref" in _norm(k) and isinstance(v, (list, dict)):
                        for d, r, rel in refs_of(v):
                            rows.append(dict(csf=cid, text=text, title=title, doc=d, ref=r, rel=rel)); got = True
                if not got: rows.append(dict(csf=cid, text=text, title=title, doc="", ref="", rel=""))
            for v in n.values():
                if isinstance(v, (list, dict)): walk(v)
    walk(obj)
    return [dict(name="json", headers=list(FIELDS), rows=rows)] if rows else []

def _reftool_table(name, grid, i, hd):
    """NIST CSF 2.0 Reference Tool export (sheet 'CSF 2.0'): columns Function, Category, Subcategory, Implementation Examples,
    Informative References. The Subcategory cell is 'GV.OC-01: text' and each line of the references cell is 'Document: identifier'.
    Exploded into one csf/doc/ref/text row per reference line; withdrawn Subcategories are left out."""
    nh = [_norm(h) for h in hd]
    si, ri = nh.index("subcategory"), nh.index("informative references")
    rows = []
    for r in grid[i + 1:]:
        sub = str(r[si]).strip() if si < len(r) and r[si] is not None else ""
        k = csf_kind(sub)
        if not k or k[0] != "subcategory": continue
        text = sub.split(":", 1)[1].strip() if ":" in sub else ""
        if text.lower().startswith("[withdrawn"): continue
        refs = str(r[ri]) if ri < len(r) and r[ri] is not None else ""
        got = False
        for line in refs.splitlines():
            if ":" not in line: continue
            d, ref = (x.strip() for x in line.split(":", 1))
            if d and ref: rows.append(dict(csf=k[1], text=text, doc=d, ref=ref)); got = True
        if not got: rows.append(dict(csf=k[1], text=text, doc="", ref=""))
    return dict(name=name, headers=["csf", "doc", "ref", "text"], rows=rows)

def _grid_table(name, grid):
    """First row in the first 15 that names at least two known columns is the header."""
    for i, row in enumerate(grid[:15]):
        hd = [str(c).strip() if c is not None else "" for c in row]
        if {"subcategory", "informative references"} <= {_norm(h) for h in hd}: return _reftool_table(name, grid, i, hd)
        if len(detect(hd)) >= 2:
            rows = []
            for r in grid[i + 1:]:
                if not any(str(c or "").strip() for c in r): continue
                rows.append({hd[j]: (str(r[j]).strip() if j < len(r) and r[j] is not None else "") for j in range(len(hd)) if hd[j]})
            return dict(name=name, headers=[h for h in hd if h], rows=rows)
    return None

def tables_from(raw, fname):
    """-> (tables, problems). A table is dict(name, headers, rows). Accepts JSON, CSV, XLSX, or a ZIP of them."""
    ext = os.path.splitext(fname or "")[1].lower(); probs = []; out = []
    if ext == ".zip" or raw[:2] == b"PK" and ext not in (".xlsx", ".xlsm"):
        try: z = zipfile.ZipFile(io.BytesIO(raw))
        except Exception: return [], ["The file is not a readable ZIP."]
        total = 0
        for zi in sorted(z.infolist(), key=lambda i: i.filename):
            e = os.path.splitext(zi.filename)[1].lower()
            if zi.is_dir() or e not in (".json", ".csv", ".xlsx"): continue
            total += zi.file_size
            if total > MAX_UPLOAD * 2: probs.append("The ZIP expands to more than 64 MiB; stopped."); break
            t, p = tables_from(z.read(zi), zi.filename); out += t; probs += p
        return out, probs
    if ext == ".json" or raw.lstrip()[:1] in (b"{", b"["):
        try: obj = json.loads(raw.decode("utf-8-sig"))
        except Exception: return [], ["The JSON file could not be parsed."]
        t = _json_tables(obj)
        return (t, []) if t else ([], ["The JSON layout was not recognised (no CSF 2.0 identifiers found). Export the table as CSV or XLSX and upload that instead."])
    if ext in (".xlsx", ".xlsm"):
        try:
            import openpyxl
            wb = openpyxl.load_workbook(io.BytesIO(raw), read_only=True, data_only=True)
        except Exception: return [], ["The workbook could not be read."]
        for ws in wb.worksheets:
            t = _grid_table(ws.title, [list(r) for r in ws.iter_rows(values_only=True)])
            if t: out.append(t)
        return out, ([] if out else ["No sheet has a header row naming CSF and reference columns."])
    text = raw.decode("utf-8-sig", "replace")
    try: dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except Exception: dialect = csv.excel
    t = _grid_table(fname or "csv", [r for r in csv.reader(io.StringIO(text), dialect)])
    return ([t], []) if t else ([], ["No header row names CSF and reference columns. Use the mapping selectors after choosing a file with a header row."])

# ---------------- analysis and commit ----------------
def analyse(tables, over=None, docname="", apply_sha=""):
    """Counts for the preview; with apply_sha set, writes the rows. over: {field: header} chosen by the admin."""
    over = over or {}; els = {}; xr = {}; skipped = []; docs = defaultdict(int); notes = []
    for t in tables:
        cm = {**detect(t["headers"]), **{k: v for k, v in over.items() if v and v in t["headers"]}}
        if "csf" not in cm: notes.append(f"{t['name']}: no CSF identifier column"); continue
        for r in t["rows"]:
            cell = (r.get(cm["csf"]) or "").strip()
            if not cell: continue
            k = csf_kind(cell)
            if not k:
                if len(skipped) < 200: skipped.append(cell[:40])
                continue
            kind, cid = k; txt = (r.get(cm.get("text", "")) or "").strip(); ttl = (r.get(cm.get("title", "")) or "").strip()
            e = els.setdefault(cid, dict(kind=kind, title="", text=""))
            if ttl and not e["title"]: e["title"] = ttl[:300]
            if txt and not e["text"]: e["text"] = txt[:2000]
            refcell = (r.get(cm.get("ref", "")) or "").strip() if "ref" in cm else ""
            if not refcell: continue
            rel = (r.get(cm.get("rel", "")) or "").strip()
            if "no relationship" in rel.lower(): continue
            doc = ((r.get(cm.get("doc", "")) or "").strip() if "doc" in cm else "") or docname.strip()
            if not doc: notes.append("Reference document name is required (no document column)."); continue
            if kind != "subcategory": continue
            is53 = "800-53" in doc
            for part in re.split(r"[,;\n]+", refcell):
                part = part.strip()
                if not part: continue
                rid = ctrl(part) if is53 else part[:60]
                if not rid:
                    if len(skipped) < 200: skipped.append(part[:40])
                    continue
                xr[(cid, doc[:120], rid)] = rel[:60]
    for (cid, doc, rid) in xr: docs[doc] += 1
    for cid in sorted(els):
        e = els[cid]
        if e["kind"] == "subcategory": e["parent"] = cid[:5]
        elif e["kind"] == "category": e["parent"] = cid[:2]
    res = dict(functions=sum(1 for e in els.values() if e["kind"] == "function"), categories=sum(1 for e in els.values() if e["kind"] == "category"),
               subcategories=sum(1 for e in els.values() if e["kind"] == "subcategory"), refs=len(xr), docs=dict(sorted(docs.items())), skipped=skipped, notes=sorted(set(notes)))
    if apply_sha:
        with conn() as c:
            for d in docs: c.execute("DELETE FROM csf_xref WHERE ref_doc=?", (d,))
            for cid, e in els.items():
                c.execute("INSERT INTO csf_elements(id,kind,parent,title,text,csf_version,source) VALUES(?,?,?,?,?,'2.0','import') ON CONFLICT(id) DO UPDATE SET "
                          "title=COALESCE(NULLIF(excluded.title,''), csf_elements.title), text=COALESCE(NULLIF(excluded.text,''), csf_elements.text)", (cid, e["kind"], e.get("parent"), e["title"], e["text"]))
            for (cid, doc, rid), rel in xr.items():
                c.execute("INSERT OR REPLACE INTO csf_xref(csf_id,ref_doc,ref_id,rel,source_sha) VALUES(?,?,?,?,?)", (cid, doc, rid, rel or None, apply_sha))
    return res

def stage(u, raw, fname):
    _need_admin(u)
    if len(raw) > MAX_UPLOAD: raise HTTPException(413, "File too large (32 MiB limit)")
    tok = secrets.token_hex(12); d = _stage_dir()
    open(os.path.join(d, tok + ".bin"), "wb").write(raw)
    json.dump(dict(name=os.path.basename(fname or "upload")[:120], sha=hashlib.sha256(raw).hexdigest(), by=u["username"]), open(os.path.join(d, tok + ".json"), "w"))
    return tok

def _staged(tok):
    if not re.fullmatch(r"[0-9a-f]{24}", tok or ""): raise HTTPException(404)
    d = _stage_dir(); p = os.path.join(d, tok)
    if not (os.path.isfile(p + ".bin") and os.path.isfile(p + ".json")): raise HTTPException(404)
    return open(p + ".bin", "rb").read(), json.load(open(p + ".json")), p

# ---------------- roll-up ----------------
def ref_docs():
    return [r["ref_doc"] for r in q("SELECT ref_doc, COUNT(*) n FROM csf_xref WHERE ref_doc LIKE '%800-53%' GROUP BY ref_doc ORDER BY n DESC, ref_doc DESC")]

def imported():
    return bool(q("SELECT 1 FROM csf_xref LIMIT 1", one=True) or q("SELECT 1 FROM csf_elements WHERE kind='subcategory' LIMIT 1", one=True))

def _status(p, f, u, n, mapped):
    if not mapped: return "no mapping"
    if f: return "not satisfied"
    if p and not u: return "satisfied"
    if p: return "partial"
    if n and not u: return "n/a"
    return "unknown"

ORDER = {"not satisfied": 4, "partial": 3, "unknown": 2, "satisfied": 1}
def worst(sts):
    sts = [s for s in sts if s in ORDER]
    return max(sts, key=ORDER.get) if sts else "n/a"

def _pct(c):
    d = c.get("satisfied", 0) + c.get("not satisfied", 0) + c.get("partial", 0) + c.get("unknown", 0)
    return None if not d else round(100.0 * c.get("satisfied", 0) / d, 1)

def _match(idx, cid):
    """{csf_id: 'exact'|'base'} for one 800-53 id: exact first, then the base control (AC-2(1) matches a crosswalk entry for AC-2)."""
    out = {}
    for s in idx.get(cid, ()): out[s] = "exact"
    b = base(cid)
    if b != cid:
        for s in idx.get(b, ()): out.setdefault(s, "base")
    return out

def profile_org(u, org=""):
    """Organisation whose profile is shown: 0 is the platform default. A tenant may only name an organisation in their scope (404 otherwise)."""
    from . import tenancy as ten
    sc = ten.current()   # exports run without the user row: the request scope carries the same allowed organisations
    allowed = (set(sc.get("allowed") or ()) if isinstance(sc, dict) else set()) if "username" not in u else ten.view_orgs(u)
    if u.get("is_platform_admin"): return int(org) if str(org or "").isdigit() else 0
    if str(org) == "0": return 0
    if org not in ("", None):
        if not str(org).isdigit() or int(org) not in (allowed or set()): raise HTTPException(404)
        return int(org)
    return min(allowed) if allowed else 0

def compute(u, org="", asset=0, ref="", function="", tier=""):
    docs = ref_docs(); refdoc = ref if ref in docs else (docs[0] if docs else "")
    idx = defaultdict(set)
    for r in q("SELECT csf_id, ref_id FROM csf_xref WHERE ref_doc=?", (refdoc,)): idx[r["ref_id"]].add(r["csf_id"])
    mapped_ids = defaultdict(list)
    for r in q("SELECT csf_id, ref_id FROM csf_xref WHERE ref_doc=? ORDER BY ref_id", (refdoc,)): mapped_ids[r["csf_id"]].append(r["ref_id"])
    cnt = defaultdict(lambda: dict(p=0, f=0, u=0, n=0, exact=0, base=0, fnd=0, poam=0))
    sql = "SELECT a.id FROM assets a WHERE 1=1"; args = []
    if asset: sql += " AND a.id=?"; args.append(int(asset))
    if org and u.get("is_platform_admin") and str(org).isdigit() and int(org): sql += " AND a.org_id=?"; args.append(int(org))
    scope = {r["id"] for r in q(sql, args)}
    if idx and scope:
        att = {}
        for r in q("SELECT asset_id, control_pk, status FROM cis_attest WHERE state='signed' AND (expires IS NULL OR expires>=?) ORDER BY id", (now(),)) if _has("cis_attest") else []:
            if r["status"] in SIGNABLE: att[(r["asset_id"], r["control_pk"])] = r["status"]
        for r in q("SELECT x.asset_id, fc.id pk, fc.nist, c.status st FROM asset_frameworks x JOIN fw_controls fc ON fc.framework_id=x.framework_id AND fc.nist IS NOT NULL AND fc.nist<>'' "
                   "LEFT JOIN checklist c ON c.asset_id=x.asset_id AND c.control_pk=fc.id"):
            if r["asset_id"] not in scope: continue
            hit = {}
            for part in re.split(r"[,;\s]+", r["nist"]):
                cid = ctrl(part)
                if cid:
                    for s, k in _match(idx, cid).items():
                        if hit.get(s) != "exact": hit[s] = k
            if not hit: continue
            st = STATUS_OF.get(att.get((r["asset_id"], r["pk"])) or r["st"] or "", "unknown")
            for s, k in hit.items():
                c = cnt[s]; c[{"pass": "p", "fail": "f", "na": "n"}.get(st, "u")] += 1; c[k] += 1
        from . import grc
        memo = {}
        for f in q("SELECT f.* FROM findings f JOIN assets a ON a.id=f.asset_id WHERE f.status IN ('Open','Pending Verification')"):
            if f["asset_id"] not in scope: continue
            key = (f.get("ref"), f.get("kind"), bool(f.get("cve")))
            if key not in memo:
                try: memo[key] = ctrl(grc.ctrl_for(f))
                except Exception: memo[key] = ""
            if memo[key]:
                for s in _match(idx, memo[key]): cnt[s]["f"] += 1; cnt[s]["fnd"] += 1
        pq = "SELECT security_control, asset_id FROM poam_items WHERE status NOT IN ('Completed','Risk Accepted')"
        for i in q(pq):
            if i["asset_id"] and i["asset_id"] not in scope: continue
            if not i["asset_id"] and (asset or (org and str(org).isdigit() and int(org))): continue
            for part in re.split(r"[,;\s]+", i["security_control"] or ""):
                cid = ctrl(part)
                if cid:
                    for s in _match(idx, cid): cnt[s]["f"] += 1; cnt[s]["poam"] += 1
    po = profile_org(u, org); prof = {}
    for r in q("SELECT * FROM csf_profile WHERE org_id IN (0, ?) ORDER BY org_id", (po,)): prof[r["csf_id"]] = r
    els = q("SELECT id, kind, parent, title, text FROM csf_elements ORDER BY id")
    cats = {e["id"]: e for e in els if e["kind"] == "category"}; fns = {e["id"]: e for e in els if e["kind"] == "function"}
    subs = []
    for e in els:
        if e["kind"] != "subcategory": continue
        c = cnt.get(e["id"], dict(p=0, f=0, u=0, n=0, exact=0, base=0, fnd=0, poam=0)); pr = prof.get(e["id"]) or {}
        st = _status(c["p"], c["f"], c["u"], c["n"], bool(mapped_ids.get(e["id"])))
        cur = pr.get("current_state") or (st if st != "no mapping" else ""); tgt = pr.get("target_state") or ""
        subs.append(dict(id=e["id"], order=len(subs), function=e["id"][:2], fname=FN.get(e["id"][:2], ""), category=e["id"][:5], cname=(cats.get(e["id"][:5]) or {}).get("title", ""),
                         title=e["title"] or "", text=e["text"] or "", status=st, controls=mapped_ids.get(e["id"], []), mapped=len(mapped_ids.get(e["id"], [])), passed=c["p"], failed=c["f"],
                         unknown=c["u"], na=c["n"], exact=c["exact"], basem=c["base"], findings=c["fnd"], poam=c["poam"], stored=pr.get("current_state") or "", current=cur, target=tgt,
                         tier=pr.get("tier") or "", note=pr.get("note") or "", gap="yes" if (tgt and cur and tgt != cur) else ""))
    if function: subs = [s for s in subs if s["function"] == function]
    if tier: subs = [s for s in subs if s["tier"] == tier]
    catrows, fnrows = [], []
    for cid in sorted({s["category"] for s in subs}):
        ch = [s for s in subs if s["category"] == cid]; cc = {k: sum(1 for s in ch if s["status"] == k) for k in LABELS}
        catrows.append(dict(id=cid, function=cid[:2], title=(cats.get(cid) or {}).get("title", ""), status=worst([s["status"] for s in ch]), counts=cc, pct=_pct(cc), n=len(ch)))
    for code in FN:
        ch = [s for s in subs if s["function"] == code]; cc = {k: sum(1 for s in ch if s["status"] == k) for k in LABELS}
        if ch or not function: fnrows.append(dict(id=code, title=(fns.get(code) or {}).get("title") or FN[code], status=worst([s["status"] for s in ch]), counts=cc, pct=_pct(cc), n=len(ch)))
    fnrows.sort(key=lambda r: r["title"])
    allc = {k: sum(r["counts"][k] for r in fnrows) for k in LABELS}
    return dict(imported=imported(), subs=subs, cats=catrows, funcs=fnrows, overall=dict(counts=allc, pct=_pct(allc)), docs=docs, ref=refdoc, org=po, assets=len(scope))

def _has(t): return bool(q("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (t,), one=True))

def sub_rows(u, sub, org="", asset=0, ref=""):
    """Checklist rows and open findings behind one subcategory (drill-down)."""
    docs = ref_docs(); refdoc = ref if ref in docs else (docs[0] if docs else "")
    idx = defaultdict(set)
    for r in q("SELECT csf_id, ref_id FROM csf_xref WHERE ref_doc=?", (refdoc,)): idx[r["ref_id"]].add(r["csf_id"])
    sql = "SELECT a.id FROM assets a WHERE 1=1"; args = []
    if asset: sql += " AND a.id=?"; args.append(int(asset))
    if org and u.get("is_platform_admin") and str(org).isdigit() and int(org): sql += " AND a.org_id=?"; args.append(int(org))
    scope = {r["id"] for r in q(sql, args)}; out = []
    for r in q("SELECT x.asset_id, a.name asset, fc.id pk, fc.ctrl_id, fc.nist, f.name fw, c.status st FROM asset_frameworks x JOIN assets a ON a.id=x.asset_id JOIN frameworks f ON f.id=x.framework_id "
               "JOIN fw_controls fc ON fc.framework_id=x.framework_id AND fc.nist IS NOT NULL AND fc.nist<>'' LEFT JOIN checklist c ON c.asset_id=x.asset_id AND c.control_pk=fc.id "
               "ORDER BY a.name COLLATE NOCASE, fc.ctrl_id"):
        if r["asset_id"] not in scope: continue
        kind = ""
        for part in re.split(r"[,;\s]+", r["nist"]):
            cid = ctrl(part); m = _match(idx, cid).get(sub) if cid else ""
            if m and kind != "exact": kind = m
        if kind: out.append(dict(asset_id=r["asset_id"], asset=r["asset"], fw=r["fw"], ctrl=r["ctrl_id"], nist=r["nist"], status=STATUS_OF.get(r["st"] or "", "unknown"), match=kind, pk=r["pk"]))
    return out

# ---------------- exports ----------------
def export_rows(u, p):
    d = compute(u, p.get("org", ""), int(p["asset"]) if str(p.get("asset") or "").isdigit() else 0, p.get("ref", ""), (p.get("function") or "").upper(), p.get("tier", ""))
    return [{"Function": s["fname"], "Category": s["category"], "Subcategory": s["id"], "Title": s["title"] or s["text"][:120], "Status": s["status"], "Controls": s["mapped"], "Pass": s["passed"], "Fail": s["failed"],
             "Unknown": s["unknown"], "N/A": s["na"], "Exact": s["exact"], "Base": s["basem"], "Current": s["current"], "Target": s["target"], "Tier": s["tier"], "Gap": s["gap"]} for s in d["subs"]]

def xref_rows(u, p):
    return [{"Subcategory": r["csf_id"], "Document": r["ref_doc"], "Reference": r["ref_id"], "Relationship": r["rel"] or ""} for r in
            q("SELECT csf_id, ref_doc, ref_id, rel FROM csf_xref ORDER BY ref_doc, csf_id, ref_id")]

def _cur_user():
    from . import tenancy as ten
    return {"is_platform_admin": not isinstance(ten.current(), dict)}

def register_report():
    from .. import reportreg
    if "csf_subcategories" not in reportreg.REGISTRY:
        reportreg.register(reportreg.ReportDef(key="csf_subcategories", title="NIST CSF 2.0 crosswalk", audience="ISSO, Auditor, Network, Server", category="Compliance", fn=lambda ctx: export_rows(_cur_user(), ctx),
                                               tags=("NIST CSF 2.0", "800-53:CA-7"), href="/compliance/csf", groups=READ, default_sort="Subcategory", default_dir="asc"))
    if "csf_xref" not in reportreg.REGISTRY:
        reportreg.register(reportreg.ReportDef(key="csf_xref", title="NIST CSF 2.0 imported crosswalk", audience="ISSO, Auditor, Network, Server", category="Compliance", fn=lambda ctx: xref_rows(_cur_user(), ctx),
                                               tags=("NIST CSF 2.0",), href="/compliance/csf", groups=READ, default_sort="Subcategory", default_dir="asc"))

# ---------------- permissions ----------------
def _may_read(u):
    from . import tenancy as ten
    if u.get("is_platform_admin") or u.get("is_admin") or set(READ) & set(u.get("group_list") or []): return True
    try: return bool(ten.admin_orgs(u))
    except Exception: return False

def _need_read(u):
    if not _may_read(u): raise HTTPException(403, "Compliance reviewers only")

def _need_admin(u):
    if not (u.get("is_platform_admin") or u.get("is_admin")): raise HTTPException(403, "Global administrator only")

def _need_profile_edit(u, org):
    """Platform admin: any org and the default (0). ISSO or tenant admin: only an organisation in their own scope (404 otherwise)."""
    from . import tenancy as ten
    if u.get("is_platform_admin"): return
    if not org: raise HTTPException(403, "Only a global administrator edits the platform default profile")
    allowed = ten.view_orgs(u) or set()
    if org not in allowed: raise HTTPException(404)
    if not ("ISSO" in (u.get("group_list") or []) or org in ten.admin_orgs(u)): raise HTTPException(403, "ISSO or tenant administrator only")

def _asset_ok(u, aid):
    if not aid: return 0
    if not q("SELECT 1 FROM assets WHERE id=?", (aid,), one=True): raise HTTPException(404)
    return aid

SCOPE_KEYS = ("org", "asset", "ref", "function", "tier")
def _scope(request, u):
    p = request.query_params; aid = int(p.get("asset") or 0) if str(p.get("asset") or "").isdigit() else 0
    fn = (p.get("function") or "").upper(); tier = p.get("tier", "")
    return dict(org=p.get("org", ""), asset=_asset_ok(u, aid), ref=p.get("ref", ""), function=fn if fn in FN else "", tier=tier if tier in TIERS else "")

COLS = [("order", "Order", "int"), ("fname", "Function"), ("category", "Category"), ("id", "Subcategory"), ("title", "Title"), ("status", "Status", "enum"), ("mapped", "Controls", "int"), ("passed", "Pass", "int"),
        ("failed", "Fail", "int"), ("unknown", "Unknown", "int"), ("na", "N/A", "int"), ("exact", "Exact", "int"), ("basem", "Base", "int"), ("current", "Current", "enum"), ("target", "Target", "enum"), ("tier", "Tier"), ("gap", "Gap", "enum")]

def _cols():
    from .. import listquery as lq
    out = []
    for k, label, *t in COLS:
        vals = LABELS if k == "status" else STATES if k in ("current", "target") else ("yes",) if k == "gap" else ()
        out.append(lq.Col(k, label, t[0] if t else "text", sortable=True, hidden=(k == "order"), values=vals))
    return out

def _common(request, u):
    orgs = q("SELECT id, name FROM orgs ORDER BY name COLLATE NOCASE") if u.get("is_platform_admin") else []
    assets = q("SELECT id, name FROM assets ORDER BY name COLLATE NOCASE LIMIT 300")
    return dict(orgs=orgs, assets=assets, admin=bool(u.get("is_platform_admin") or u.get("is_admin")), msg=request.query_params.get("msg", ""), FN=FN, TIERS=TIERS, STATES=STATES)

@router.get("/compliance/csf", response_class=HTMLResponse)
def page(request: Request, u=Depends(user)):
    _need_read(u); sc = _scope(request, u); d = compute(u, **sc)
    from .. import listview
    L = listview.build_py(request, d["subs"], _cols(), "order", "asc", me=u["username"], keep_keys=SCOPE_KEYS)
    return render(request, "csf.html", u, d=d, L=L, sc=sc, can_edit=_can_edit(u, d["org"]), **_common(request, u))

def _can_edit(u, org):
    try: _need_profile_edit(u, org); return True
    except HTTPException: return False

@router.get("/compliance/csf/import", response_class=HTMLResponse)
def import_form(request: Request, u=Depends(user), tok: str = ""):
    _need_admin(u); pv = None; p = request.query_params
    if tok:
        raw, meta, _ = _staged(tok); tables, probs = tables_from(raw, meta["name"])
        over = {f: p.get("c_" + f, "") for f in FIELDS}; docname = p.get("docname", "")
        res = analyse(tables, over, docname) if tables else dict(functions=0, categories=0, subcategories=0, refs=0, docs={}, skipped=[], notes=[])
        heads = sorted({h for t in tables for h in t["headers"]}, key=str.lower)
        det = {}
        for t in tables: det = {**detect(t["headers"]), **det}
        pv = dict(tok=tok, name=meta["name"], sha=meta["sha"][:8], problems=probs, res=res, heads=heads, det=det, over=over, docname=docname, seen=bool(q("SELECT 1 FROM csf_import WHERE sha256=?", (meta["sha"],), one=True)))
    return render(request, "csf_import.html", u, pv=pv, FIELDS=FIELDS, seeded=imported(), msg=p.get("msg", ""))

@router.post("/compliance/csf/import")
async def import_upload(request: Request, file: UploadFile = File(...), u=Depends(user)):
    _need_admin(u)
    from .. import security as sec
    raw = await sec.read_upload_limited(file, max_bytes=MAX_UPLOAD, allow_ext={".json", ".csv", ".xlsx", ".zip"})
    return RedirectResponse("/compliance/csf/import?tok=" + stage(u, raw, file.filename or "upload"), 303)

@router.post("/compliance/csf/import/commit")
async def import_commit(request: Request, u=Depends(user)):
    _need_admin(u); f = await request.form(); tok = str(f.get("tok", ""))
    raw, meta, path = _staged(tok); tables, probs = tables_from(raw, meta["name"])
    if not tables: raise HTTPException(400, "Nothing to import: " + " ".join(probs))
    if q("SELECT 1 FROM csf_import WHERE sha256=?", (meta["sha"],), one=True):
        for e in (".bin", ".json"): os.remove(path + e)
        return RedirectResponse("/compliance/csf?msg=That+file+was+already+imported", 303)
    over = {k: str(f.get("c_" + k, "")) for k in FIELDS}
    res = analyse(tables, over, str(f.get("docname", "")), apply_sha=meta["sha"])
    if not res["subcategories"] and not res["refs"]: raise HTTPException(400, "No valid CSF 2.0 identifiers found; check the column choices.")
    ex("INSERT INTO csf_import(fname,sha256,kind,rows,who,ts,note) VALUES(?,?,?,?,?,?,?)", (meta["name"], meta["sha"], "informative_references", res["refs"], u["username"], now(), "; ".join(res["notes"])[:300]))
    for e in (".bin", ".json"): os.remove(path + e)
    audit(u, f"csf: imported file_sha={meta['sha'][:8]} subcategories={res['subcategories']} refs={res['refs']} skipped={len(res['skipped'])}")
    return RedirectResponse(f"/compliance/csf?msg=Imported+{res['refs']}+references+for+{res['subcategories']}+subcategories", 303)

def _dl(fmt, key, request, u):
    _need_read(u); audit(u, f"csf: export fmt={fmt}")
    from urllib.parse import urlencode
    return RedirectResponse(f"/export/{key}?" + urlencode([("fmt", fmt)] + list(request.query_params.multi_items())), 303)

@router.get("/compliance/csf/export.csv")
def dl_csv(request: Request, u=Depends(user)): return _dl("csv", "csf_subcategories", request, u)
@router.get("/compliance/csf/export.xlsx")
def dl_xlsx(request: Request, u=Depends(user)): return _dl("xlsx", "csf_subcategories", request, u)
@router.get("/compliance/csf/export.json")
def dl_json(request: Request, u=Depends(user)): return _dl("json", "csf_subcategories", request, u)
@router.get("/compliance/csf/xref.csv")
def dl_xref(request: Request, u=Depends(user)): return _dl("csv", "csf_xref", request, u)

# ---------------- profile ----------------
def set_profile(u, org, csf_id, cur="", tgt="", tier="", note=""):
    if not SUB_RX.match(csf_id or "") or not q("SELECT 1 FROM csf_elements WHERE id=?", (csf_id,), one=True): raise HTTPException(404)
    if cur and cur not in STATES or tgt and tgt not in STATES: raise HTTPException(400, "Unknown state")
    if tier and tier not in TIERS: raise HTTPException(400, "Tier is 1 to 4")
    ex("INSERT INTO csf_profile(org_id,csf_id,current_state,target_state,tier,note,updated_by,updated_ts) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(org_id,csf_id) DO UPDATE SET current_state=excluded.current_state, "
       "target_state=excluded.target_state, tier=excluded.tier, note=excluded.note, updated_by=excluded.updated_by, updated_ts=excluded.updated_ts", (org, csf_id, cur or None, tgt or None, tier or None, (note or "")[:500], u["username"], now()))
    audit(u, f"csf: profile set org={org} csf={csf_id} current={cur or '-'} target={tgt or '-'}")

def compute_current(u, org):
    d = compute(u, org=str(org)); n = 0
    for s in d["subs"]:
        if s["status"] == "no mapping": continue
        ex("INSERT INTO csf_profile(org_id,csf_id,current_state,updated_by,updated_ts) VALUES(?,?,?,?,?) ON CONFLICT(org_id,csf_id) DO UPDATE SET current_state=excluded.current_state, updated_by=excluded.updated_by, updated_ts=excluded.updated_ts",
           (org, s["id"], s["status"], u["username"], now())); n += 1
    audit(u, f"csf: profile computed org={org} n={n}"); return n

@router.get("/compliance/csf/profile", response_class=HTMLResponse)
def profile_page(request: Request, u=Depends(user)):
    _need_read(u); sc = _scope(request, u); d = compute(u, org=sc["org"], function=sc["function"])
    return render(request, "csf_profile.html", u, d=d, sc=sc, can_edit=_can_edit(u, d["org"]), **_common(request, u))

def _org_arg(u, org):
    o = profile_org(u, org); _need_profile_edit(u, o); return o

@router.post("/compliance/csf/profile/set")
async def profile_set(request: Request, u=Depends(user)):
    f = await request.form(); org = _org_arg(u, str(f.get("org", "")))
    set_profile(u, org, str(f.get("csf_id", "")), str(f.get("current", "")), str(f.get("target", "")), str(f.get("tier", "")), str(f.get("note", "")))
    return RedirectResponse(f"/compliance/csf/profile?org={org}&msg=Saved", 303)

@router.post("/compliance/csf/profile/compute")
def profile_compute(u=Depends(user), org: str = Form("")):
    o = _org_arg(u, org); n = compute_current(u, o)
    return RedirectResponse(f"/compliance/csf/profile?org={o}&msg=Computed+current+state+for+{n}+subcategories", 303)

# ---------------- function drill-down (declared last so it does not shadow the fixed paths) ----------------
@router.get("/compliance/csf/{function}", response_class=HTMLResponse)
def function_page(request: Request, function: str, u=Depends(user)):
    _need_read(u); fn = function.upper()
    if fn not in FN: raise HTTPException(404)
    sc = _scope(request, u); sc["function"] = fn; d = compute(u, **sc)
    sub = request.query_params.get("sub", ""); rows = []
    if sub:
        if not SUB_RX.match(sub) or sub[:2] != fn: raise HTTPException(404)
        rows = sub_rows(u, sub, sc["org"], sc["asset"], sc["ref"])
    return render(request, "csf_function.html", u, d=d, sc=sc, fn=fn, sub=sub, rows=rows, **_common(request, u))

try: register_report()
except Exception: pass


# ── Pillar 122: NIST CSF 2.0 Profile Tier Gap & Target Maturity Auditor ───────

def audit_nist_csf_profile_gap(*, top_n: int = 25) -> dict:
    """Audit csf_profile for subcategories with current_state below target_state, missing target_state, or unattributed updates."""
    from datetime import datetime, timezone
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        rows = [dict(r) for r in q("SELECT org_id, csf_id, current_state, target_state, tier, updated_by FROM csf_profile LIMIT 500")]
    except Exception:
        rows = []
    missing_target = [r for r in rows if not (r.get("target_state") or "").strip()]
    not_met = [r for r in rows if (r.get("target_state") or "").strip() and (r.get("current_state") or "").lower() != (r.get("target_state") or "").lower()]
    unattributed = [r for r in rows if not (r.get("updated_by") or "").strip()]
    findings = []
    for r in not_met[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "csf_profile_below_target",
            "csf_id": r.get("csf_id"),
            "detail": f"NIST CSF '{r.get('csf_id')}' current_state='{r.get('current_state')}' lags target_state='{r.get('target_state')}'.",
        })
    for r in missing_target[:top_n]:
        findings.append({
            "severity": "low",
            "category": "csf_profile_missing_target",
            "csf_id": r.get("csf_id"),
            "detail": f"NIST CSF '{r.get('csf_id')}' has no target_state defined.",
        })
    for r in unattributed[:top_n]:
        findings.append({
            "severity": "low",
            "category": "csf_profile_unattributed_update",
            "csf_id": r.get("csf_id"),
            "detail": f"NIST CSF '{r.get('csf_id')}' profile entry has no updated_by actor.",
        })
    score = 100
    score -= min(50, len(not_met) * 15)
    score -= min(25, len(missing_target) * 10)
    score -= min(25, len(unattributed) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.nist_csf_profile_gap.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "profile_entries": len(rows),
            "below_target_entries": len(not_met),
            "missing_target_entries": len(missing_target),
            "unattributed_entries": len(unattributed),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/nist-csf-profile-gap-audit")
def api_nist_csf_profile_gap_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_nist_csf_profile_gap(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# NIST CSF 2.0 Profile Tier Gap & Target Maturity ({data['grade']} / {data['score']})",
            f"- Entries: {sm['profile_entries']} | Below Target: {sm['below_target_entries']} | Missing Target: {sm['missing_target_entries']} | Unattributed: {sm['unattributed_entries']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)

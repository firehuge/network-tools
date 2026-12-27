"""CIS Controls v8.1 roll-up (B-21), built only from mappings found in benchmark files the customer imported.

MMIT ships NO CIS text: no safeguard titles, descriptions or implementation-group explanations. The module stores identifiers (1.1, IG1 ...), the
customer's own mappings (taken from the "CIS Controls:" block that app/cisimport.py writes into fw_controls.discussion) and MMIT's own counts. A
customer who wants titles or Implementation Group flags in reports uploads a file they obtained under their own CIS account; titles are stored
only from such a file. Rules and layout: docs/compliance/specs/SPEC-B21-cis-rollup.md."""
import re, io, csv, json, os, hashlib, datetime as dt, secrets
from fastapi import APIRouter, Request, Depends, HTTPException, Form, UploadFile, File
from fastapi.responses import HTMLResponse, RedirectResponse
from ..db import q, ex, now, conn
from ..main import user, require, render, audit

router = APIRouter()
SCHEMA = """
CREATE TABLE IF NOT EXISTS cis_ctrl_map(
  framework_id INTEGER NOT NULL, control_pk INTEGER NOT NULL, safeguard TEXT NOT NULL, controls_version TEXT, source TEXT NOT NULL,
  PRIMARY KEY(framework_id, control_pk, safeguard));
CREATE INDEX IF NOT EXISTS ix_ccm_sg ON cis_ctrl_map(safeguard);
CREATE TABLE IF NOT EXISTS cis_controls_catalog(
  safeguard TEXT PRIMARY KEY, control_no INTEGER, ig1 INTEGER DEFAULT 0, ig2 INTEGER DEFAULT 0, ig3 INTEGER DEFAULT 0, title TEXT, source TEXT);
CREATE TABLE IF NOT EXISTS cis_rollup_runs(id INTEGER PRIMARY KEY, org_id INTEGER, ig TEXT, scope TEXT, ts TEXT, who TEXT, summary TEXT);
"""
READ = ("ISSO", "Auditor", "Network", "Server")
IDS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "cis_controls_ids.json")
MAX_UPLOAD = 2 * 1024 * 1024
SG_RX = re.compile(r"^\d{1,2}\.\d{1,2}$")
SG_TOK = re.compile(r"^\d{1,2}\.\d{1,2}$"); VER_TOK = re.compile(r"^v?(?:7|7\.1|8|8\.1)$", re.I)
STATUS_OF = {"NotAFinding": "pass", "Open": "fail", "Not_Applicable": "na"}   # anything else: unknown
SIGNABLE = ("NotAFinding", "Open", "Not_Applicable")
LABELS = ("pass", "partial", "fail", "unknown", "n/a", "not mapped")

def _stage_dir():
    d = os.path.join(os.environ.get("DATA_DIR", "data"), "cis_stage"); os.makedirs(d, exist_ok=True); return d

# ---------------- identifiers ----------------
def sg_key(s):
    """Numeric order key: 1.2 < 1.10 < 2.1."""
    a, b = s.split("."); return (int(a), int(b))

def parse_block(text):
    """[(safeguard, version)] from the 'CIS Controls:' block of a discussion text. Keeps ids and the printed version only; any title text on the line is discarded."""
    out, seen, on = [], set(), False
    for line in (text or "").splitlines():
        if not on:
            on = line.strip().lower() == "cis controls:"; continue
        if not line.strip(): break
        tk = line.split(None, 2)
        ver = ""
        if len(tk) > 1 and VER_TOK.match(tk[0]) and SG_TOK.match(tk[1]): ver, tk = tk[0], tk[1:]
        if not tk or not SG_TOK.match(tk[0]) or tk[0] in seen: continue
        seen.add(tk[0]); out.append((tk[0], ver))
    return out

def extract(framework_id):
    """Re-read the mappings of one imported framework (source 'import' rows only; mappings from an uploaded file are kept). Idempotent. Returns the row count."""
    rows = q("SELECT id, discussion FROM fw_controls WHERE framework_id=? AND discussion LIKE '%CIS Controls:%'", (framework_id,))
    n = 0
    with conn() as c:
        c.execute("DELETE FROM cis_ctrl_map WHERE framework_id=? AND source='import'", (framework_id,))
        for r in rows:
            for sg, ver in parse_block(r["discussion"]):
                c.execute("INSERT OR IGNORE INTO cis_ctrl_map(framework_id,control_pk,safeguard,controls_version,source) VALUES(?,?,?,?,'import')", (framework_id, r["id"], sg, ver)); n += 1
    return n

def rebuild_all():
    tot = 0
    if not q("SELECT 1 FROM sqlite_master WHERE type='table' AND name='frameworks'", one=True): return 0   # content tables not created yet (module-only setups)
    for f in q("SELECT id, key FROM frameworks ORDER BY key"):
        n = extract(f["id"]); tot += n
        if n: audit_sys(f"cisrollup: extracted framework={f['key']} rows={n}")
    return tot

def audit_sys(msg):
    try: ex("INSERT INTO audit(ts,who,action) VALUES(?,?,?)", (now(), "system", msg))
    except Exception: pass

def load_catalog_file():
    """Optional admin-generated identifiers file (scripts/cis_controls_ids.py): safeguard -> digits of the Implementation Groups it belongs to. No text."""
    if not os.path.isfile(IDS_FILE): return 0
    try: d = json.load(open(IDS_FILE))
    except Exception: return 0
    n = 0
    for sg, igs in (d.get("safeguards") or {}).items():
        if not SG_RX.match(sg): continue
        igs = str(igs)
        ex("INSERT INTO cis_controls_catalog(safeguard,control_no,ig1,ig2,ig3,source) VALUES(?,?,?,?,?,'bundled_ids') ON CONFLICT(safeguard) DO UPDATE SET control_no=excluded.control_no, "
           "ig1=excluded.ig1, ig2=excluded.ig2, ig3=excluded.ig3, source=CASE WHEN cis_controls_catalog.source='user_file' THEN 'user_file' ELSE 'bundled_ids' END WHERE cis_controls_catalog.source<>'user_file'",
           (sg, int(sg.split(".")[0]), int("1" in igs), int("2" in igs), int("3" in igs))); n += 1
    return n

def migrate():
    load_catalog_file()
    if not q("SELECT 1 FROM settings WHERE k='cisrollup_backfilled'", one=True):
        try: rebuild_all()
        finally: ex("INSERT OR REPLACE INTO settings(k,v) VALUES('cisrollup_backfilled','1')")

def on_framework_saved(fid):
    try: n = extract(fid)
    except Exception: return 0
    if n:
        key = (q("SELECT key FROM frameworks WHERE id=?", (fid,), one=True) or {}).get("key", "")
        audit_sys(f"cisrollup: extracted framework={key} rows={n}")
    return n

# ---------------- roll-up ----------------
def _ver_ok(ver, want):
    if not want: return True
    v = (ver or "").lower().lstrip("v")
    return v == "" if want == "none" else v.startswith(want.lower().lstrip("v"))

def catalog():
    return {r["safeguard"]: r for r in q("SELECT * FROM cis_controls_catalog")}

def _status(p, f, u, n, mapped):
    if not mapped: return "not mapped"
    if f: return "fail"
    if n == mapped: return "n/a"
    if p and not u: return "pass"
    if p: return "partial"
    return "unknown"

def _has_class():
    return bool(q("SELECT 1 FROM sqlite_master WHERE type='table' AND name='control_class'", one=True))

def rollup(u, ig="", framework="", asset=0, org="", version=""):
    """-> dict(rows, controls, overall, flags). Rows are per safeguard in numeric order. Tenancy comes from db.q() (assets are scoped); a platform admin may pick an org."""
    cat = catalog(); ig = ig if ig in ("IG1", "IG2", "IG3") else ""
    ig_known = any(r["ig1"] or r["ig2"] or r["ig3"] for r in cat.values())
    sql = ("SELECT m.safeguard, m.controls_version ver, m.framework_id, m.control_pk, x.asset_id, c.status st FROM cis_ctrl_map m "
           "JOIN asset_frameworks x ON x.framework_id=m.framework_id JOIN assets a ON a.id=x.asset_id LEFT JOIN checklist c ON c.asset_id=x.asset_id AND c.control_pk=m.control_pk WHERE 1=1")
    args = []
    if framework: sql += " AND m.framework_id IN (SELECT id FROM frameworks WHERE key=?)"; args.append(framework)
    if asset: sql += " AND a.id=?"; args.append(int(asset))
    if org and u.get("is_platform_admin") and str(org).isdigit(): sql += " AND a.org_id=?"; args.append(int(org))
    data = [r for r in q(sql, args) if _ver_ok(r["ver"], version)]
    att = {}
    for r in q("SELECT asset_id, control_pk, status FROM cis_attest WHERE state='signed' AND (expires IS NULL OR expires>=?) ORDER BY id", (now(),)):
        if r["status"] in SIGNABLE: att[(r["asset_id"], r["control_pk"])] = r["status"]
    cls = {}
    if _has_class():
        for r in q("SELECT fc.id pk, cc.class FROM control_class cc JOIN frameworks f ON f.key=cc.framework_key JOIN fw_controls fc ON fc.framework_id=f.id AND fc.ctrl_id=cc.ctrl_id"): cls[r["pk"]] = r["class"]
    per = {}
    for r in data:
        st = att.get((r["asset_id"], r["control_pk"])) or r["st"]; k = STATUS_OF.get(st, "unknown")
        d = per.setdefault(r["safeguard"], dict(mapped=0, **{"pass": 0, "fail": 0, "unknown": 0, "na": 0, "A": 0, "B": 0, "C": 0}))
        d["mapped"] += 1; d[k] += 1
        if cls.get(r["control_pk"]) in ("A", "B", "C"): d[cls[r["control_pk"]]] += 1
    ids = sorted(set(cat) | {r["safeguard"] for r in q("SELECT DISTINCT safeguard FROM cis_ctrl_map")}, key=sg_key)
    rows = []
    for sg in ids:
        c = cat.get(sg) or {}; d = per.get(sg) or dict(mapped=0, **{"pass": 0, "fail": 0, "unknown": 0, "na": 0, "A": 0, "B": 0, "C": 0})
        flags = {i: (bool(c.get("ig" + i)) if ig_known and sg in cat else None) for i in "123"}
        if ig and ig_known and not flags[ig[2]]: continue
        no, sgn = sg_key(sg)
        rows.append(dict(id=no * 1000 + sgn, control_no=no, safeguard=sg, title=c.get("title") or "", ig1=flags["1"], ig2=flags["2"], ig3=flags["3"], mapped=d["mapped"], passed=d["pass"], failed=d["fail"],
                         unknown=d["unknown"], na=d["na"], status=_status(d["pass"], d["fail"], d["unknown"], d["na"], d["mapped"]), class_a=d["A"], class_b=d["B"], class_c=d["C"]))
    ctl = {}
    for r in rows:
        c = ctl.setdefault(r["control_no"], {k: 0 for k in LABELS}); c[r["status"]] += 1
    controls = [dict(control_no=n, **c, pct=_pct(c)) for n, c in sorted(ctl.items())]
    tot = {k: sum(c[k] for c in ctl.values()) for k in LABELS}
    v7 = sorted({f["name"] for f in q("SELECT DISTINCT f.name FROM cis_ctrl_map m JOIN frameworks f ON f.id=m.framework_id WHERE m.controls_version<>'' AND m.controls_version NOT LIKE 'v8%' AND m.controls_version NOT LIKE '8%'")})
    return dict(rows=rows, controls=controls, overall=dict(tot, pct=_pct(tot)), ig_unknown=bool(ig and not ig_known), ig_known=ig_known, older_versions=v7, has_class=_has_class(),
                has_titles=any(r["title"] for r in rows), mapped_any=bool(q("SELECT 1 FROM cis_ctrl_map LIMIT 1", one=True)))

def _pct(c):
    base = c["pass"] + c["fail"] + c["partial"] + c["unknown"]
    return round(100.0 * c["pass"] / base, 1) if base else None

def export_rows(u, params):
    """Rows for /export/cis_controls: the same roll-up with the page's scope parameters (ig, framework, asset, org, version)."""
    d = rollup(u, params.get("ig", ""), params.get("framework", ""), int(params.get("asset") or 0) if str(params.get("asset") or "").isdigit() else 0, params.get("org", ""), params.get("version", ""))
    out = []
    for r in d["rows"]:
        o = {"Control": r["control_no"], "Safeguard": r["safeguard"]}
        if d["has_titles"]: o["Title"] = r["title"]
        o.update({"IG1": _yn(r["ig1"]), "IG2": _yn(r["ig2"]), "IG3": _yn(r["ig3"]), "Mapped": r["mapped"], "Pass": r["passed"], "Fail": r["failed"], "Unknown": r["unknown"], "N/A": r["na"], "Status": r["status"]})
        if d["has_class"]: o.update({"Class A": r["class_a"], "Class B": r["class_b"], "Class C": r["class_c"]})
        out.append(o)
    return out

def _yn(v): return "" if v is None else "yes" if v else "no"

def rows_from_scope(ctx):
    """ReportDef.fn: the signed-in user is read from the request context by the export route; reports run with the tenant scope already applied by db.q()."""
    from ..p4 import tenancy as ten
    cur = ten.current()
    u = {"is_platform_admin": not isinstance(cur, dict)}
    return export_rows(u, ctx)

def register_report():
    from .. import reportreg
    if "cis_controls" in reportreg.REGISTRY: return
    reportreg.register(reportreg.ReportDef(key="cis_controls", title="CIS Controls roll-up", audience="ISSO, Auditor, Network, Server", category="Compliance", fn=rows_from_scope,
                                           tags=("CIS Controls v8.1", "800-53:CM-2"), href="/compliance/cis-controls", groups=READ, default_sort="Control", default_dir="asc"))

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

def _asset_ok(u, aid):
    if not aid: return 0
    if not q("SELECT 1 FROM assets WHERE id=?", (aid,), one=True): raise HTTPException(404)   # q() applies the tenant scope: another customer's asset is simply absent
    return aid

def _scope(request, u):
    p = request.query_params; aid = int(p.get("asset") or 0) if str(p.get("asset") or "").isdigit() else 0
    return dict(ig=p.get("ig", ""), framework=p.get("framework", ""), asset=_asset_ok(u, aid), org=p.get("org", ""), version=p.get("version", ""))

COLS = [("id", "Order", "int"), ("control_no", "Control", "int"), ("safeguard", "Safeguard"), ("title", "Title"), ("ig1", "IG1", "bool"), ("ig2", "IG2", "bool"), ("ig3", "IG3", "bool"),
        ("mapped", "Mapped", "int"), ("passed", "Pass", "int"), ("failed", "Fail", "int"), ("unknown", "Unknown", "int"), ("na", "N/A", "int"), ("status", "Status", "enum"),
        ("class_a", "Class A", "int"), ("class_b", "Class B", "int"), ("class_c", "Class C", "int")]

def _cols(d):
    from .. import listquery as lq
    out = []
    for k, label, *t in COLS:
        if k == "title" and not d["has_titles"]: continue
        if k.startswith("class_") and not d["has_class"]: continue
        out.append(lq.Col(k, label, t[0] if t else "text", sortable=(k != "safeguard"), hidden=(k == "id"), values=LABELS if k == "status" else ()))
    return out

SCOPE_KEYS = ("ig", "framework", "asset", "org", "version")

@router.get("/compliance/cis-controls", response_class=HTMLResponse)
def page(request: Request, u=Depends(user)):
    require_ok(u); sc = _scope(request, u); d = rollup(u, **sc)
    from .. import listview
    L = listview.build_py(request, d["rows"], _cols(d), "id", "asc", me=u["username"], keep_keys=SCOPE_KEYS)
    fws = q("SELECT DISTINCT f.key, f.name, f.version FROM frameworks f JOIN cis_ctrl_map m ON m.framework_id=f.id ORDER BY f.name COLLATE NOCASE, f.version")
    assets = q("SELECT id, name FROM assets ORDER BY name COLLATE NOCASE LIMIT 300")
    orgs = q("SELECT id, name FROM orgs ORDER BY name COLLATE NOCASE") if u.get("is_platform_admin") else []
    return render(request, "cis_rollup.html", u, d=d, L=L, sc=sc, fws=fws, assets=assets, orgs=orgs, admin=bool(u.get("is_platform_admin") or u.get("is_admin")), msg=request.query_params.get("msg", ""))

def require_ok(u): _need_read(u)

@router.get("/compliance/cis-controls/mapping", response_class=HTMLResponse)
def mapping_form(request: Request, u=Depends(user)):
    _need_admin(u); return render(request, "cis_mapping.html", u, preview=None, msg=request.query_params.get("msg", ""))

@router.get("/compliance/cis-controls/{safeguard}", response_class=HTMLResponse)
def drill(request: Request, safeguard: str, u=Depends(user)):
    _need_read(u)
    if not SG_RX.match(safeguard): raise HTTPException(404)
    sc = _scope(request, u)
    sql = ("SELECT a.id asset_id, a.name asset, f.key fw, fc.id pk, fc.ctrl_id, fc.title, c.status st, m.controls_version ver FROM cis_ctrl_map m JOIN frameworks f ON f.id=m.framework_id JOIN fw_controls fc ON fc.id=m.control_pk "
           "JOIN asset_frameworks x ON x.framework_id=m.framework_id JOIN assets a ON a.id=x.asset_id LEFT JOIN checklist c ON c.asset_id=x.asset_id AND c.control_pk=m.control_pk WHERE m.safeguard=?")
    args = [safeguard]
    if sc["framework"]: sql += " AND f.key=?"; args.append(sc["framework"])
    if sc["asset"]: sql += " AND a.id=?"; args.append(sc["asset"])
    if sc["org"] and u.get("is_platform_admin") and str(sc["org"]).isdigit(): sql += " AND a.org_id=?"; args.append(int(sc["org"]))
    att = {(r["asset_id"], r["control_pk"]): r["status"] for r in q("SELECT asset_id, control_pk, status FROM cis_attest WHERE state='signed' AND (expires IS NULL OR expires>=?) ORDER BY id", (now(),)) if r["status"] in SIGNABLE}
    cls = {}
    if _has_class(): cls = {r["pk"]: r["class"] for r in q("SELECT fc.id pk, cc.class FROM control_class cc JOIN frameworks f ON f.key=cc.framework_key JOIN fw_controls fc ON fc.framework_id=f.id AND fc.ctrl_id=cc.ctrl_id")}
    rows = []
    for r in q(sql + " ORDER BY a.name COLLATE NOCASE, f.key, fc.ctrl_id", args):
        a = att.get((r["asset_id"], r["pk"])); st = a or r["st"]
        rows.append(dict(r, status=STATUS_OF.get(st, "unknown"), source="signed attestation" if a else "checklist", cls=cls.get(r["pk"], "")))
    cat = (q("SELECT * FROM cis_controls_catalog WHERE safeguard=?", (safeguard,), one=True) or {})
    return render(request, "cis_safeguard.html", u, sg=safeguard, title=cat.get("title") or "", rows=rows, sc=sc, has_class=bool(cls))

def _csv_dl(path, request, u):
    _need_read(u)
    from urllib.parse import urlencode
    fmt = {"csv": "csv", "xlsx": "xlsx", "json": "json"}[path]
    qs = [(k, v) for k, v in request.query_params.multi_items() if k != "fmt"]
    return RedirectResponse("/export/cis_controls?" + urlencode([("fmt", fmt)] + qs), 303)

@router.get("/compliance/cis-controls.csv")
def dl_csv(request: Request, u=Depends(user)): return _csv_dl("csv", request, u)
@router.get("/compliance/cis-controls.xlsx")
def dl_xlsx(request: Request, u=Depends(user)): return _csv_dl("xlsx", request, u)
@router.get("/compliance/cis-controls.json")
def dl_json(request: Request, u=Depends(user)): return _csv_dl("json", request, u)

# ---------------- user-supplied mapping or identifier file ----------------
def parse_upload(text):
    """CSV with a header. Mapping rows: framework_key, ctrl_id, safeguard[, title]. Identifier rows: safeguard, ig1, ig2, ig3[, title]. -> (kind, rows, problems)"""
    rd = csv.DictReader(io.StringIO(text)); hd = [(h or "").strip().lower() for h in (rd.fieldnames or [])]; rows, bad = [], 0
    if {"framework_key", "ctrl_id", "safeguard"} <= set(hd): kind = "mapping"
    elif "safeguard" in hd and ({"ig1", "ig2", "ig3"} & set(hd)): kind = "catalog"
    else: return "", [], ["The header must be framework_key, ctrl_id, safeguard[, title] (a mapping) or safeguard, ig1, ig2, ig3[, title] (an identifier list)."]
    for r in rd:
        r = {(k or "").strip().lower(): (v or "").strip() for k, v in r.items()}
        if not SG_RX.match(r.get("safeguard", "")): bad += 1; continue
        if kind == "mapping" and not (r.get("framework_key") and r.get("ctrl_id")): bad += 1; continue
        rows.append(r)
    return kind, rows, ([f"{bad} row(s) skipped: not a safeguard id like 1.1 or missing a key."] if bad else [])

def _truthy(v): return str(v).strip().lower() in ("1", "x", "y", "yes", "true", "t")

@router.post("/compliance/cis-controls/mapping/preview", response_class=HTMLResponse)
async def mapping_preview(request: Request, file: UploadFile = File(...), u=Depends(user)):
    _need_admin(u)
    from .. import security as sec
    raw = await sec.read_upload_limited(file, allow_ext={".csv", ".txt"}); text = raw.decode("utf-8-sig", "replace")
    kind, rows, problems = parse_upload(text); sha = hashlib.sha256(raw).hexdigest()
    miss = 0; titles = sum(1 for r in rows if r.get("title"))
    if kind == "mapping":
        for r in rows:
            if not q("SELECT 1 FROM fw_controls c JOIN frameworks f ON f.id=c.framework_id WHERE f.key=? AND c.ctrl_id=?", (r["framework_key"], r["ctrl_id"]), one=True): miss += 1
    tok = secrets.token_hex(12)
    with open(os.path.join(_stage_dir(), tok + ".json"), "w") as fh: json.dump(dict(kind=kind, rows=rows, sha=sha, by=u["username"]), fh)
    return render(request, "cis_mapping.html", u, preview=dict(kind=kind, n=len(rows), titles=titles, missing=miss, problems=problems, sha=sha[:8], tok=tok), msg="")

@router.post("/compliance/cis-controls/mapping/commit")
def mapping_commit(u=Depends(user), tok: str = Form(...)):
    _need_admin(u)
    if not re.fullmatch(r"[0-9a-f]{24}", tok): raise HTTPException(400)
    path = os.path.join(_stage_dir(), tok + ".json")
    if not os.path.isfile(path): raise HTTPException(404, "Upload expired: preview the file again")
    st = json.load(open(path)); n = t = 0
    if st["kind"] == "mapping":
        for r in st["rows"]:
            c = q("SELECT c.id, c.framework_id FROM fw_controls c JOIN frameworks f ON f.id=c.framework_id WHERE f.key=? AND c.ctrl_id=?", (r["framework_key"], r["ctrl_id"]), one=True)
            if not c: continue
            ex("INSERT OR IGNORE INTO cis_ctrl_map(framework_id,control_pk,safeguard,controls_version,source) VALUES(?,?,?,?,'user_mapping')", (c["framework_id"], c["id"], r["safeguard"], r.get("version", ""))); n += 1
            if r.get("title"): _title(r["safeguard"], r["title"]); t += 1
    else:
        for r in st["rows"]:
            ex("INSERT INTO cis_controls_catalog(safeguard,control_no,ig1,ig2,ig3,title,source) VALUES(?,?,?,?,?,?,'user_file') ON CONFLICT(safeguard) DO UPDATE SET ig1=excluded.ig1, ig2=excluded.ig2, ig3=excluded.ig3, "
               "title=COALESCE(excluded.title, cis_controls_catalog.title), source='user_file'", (r["safeguard"], int(r["safeguard"].split(".")[0]), int(_truthy(r.get("ig1"))), int(_truthy(r.get("ig2"))), int(_truthy(r.get("ig3"))), r.get("title") or None)); n += 1
            t += 1 if r.get("title") else 0
    os.remove(path)
    audit(u, f"cisrollup: mapping imported file_sha={st['sha'][:8]} rows={n} titles={'yes' if t else 'no'}")
    return RedirectResponse("/compliance/cis-controls?msg=Imported+" + str(n) + "+rows", 303)

def _title(sg, title):
    ex("INSERT INTO cis_controls_catalog(safeguard,control_no,title,source) VALUES(?,?,?,'user_file') ON CONFLICT(safeguard) DO UPDATE SET title=excluded.title", (sg, int(sg.split(".")[0]), title[:300]))

@router.post("/compliance/cis-controls/rebuild")
def rebuild(u=Depends(user)):
    _need_admin(u); n = rebuild_all(); audit(u, f"cisrollup: rebuilt mappings rows={n}")
    return RedirectResponse(f"/compliance/cis-controls?msg=Re-read+{n}+mappings", 303)

try: register_report()
except Exception: pass


# ---------------------------------------------------------------------------
# Pillar 80: CIS Controls v8 IG1/IG2/IG3 Mapping Coverage & Rollup Freshness Auditor
# ---------------------------------------------------------------------------
def audit_cis_controls_rollup(org_id=None) -> dict:
    """Audit CIS Controls v8 catalog safeguard mapping coverage and periodic rollup freshness."""
    from datetime import datetime, timezone
    from app.db import q as _q

    now = datetime.now(timezone.utc)
    params = (org_id,) if org_id is not None else ()
    where = " WHERE org_id=?" if org_id is not None else ""

    def _safe(sql, p=()):
        try:
            return _q(sql, p) or []
        except Exception:
            return []

    catalog = _safe("SELECT safeguard, control_no, ig1, ig2, ig3 FROM cis_controls_catalog", ())
    mapped = _safe("SELECT DISTINCT safeguard FROM cis_ctrl_map", ())
    runs = (
        _safe("SELECT id, ig, scope, ts FROM cis_rollup_runs WHERE org_id=? ORDER BY id DESC LIMIT 20", (org_id,))
        if org_id is not None else
        _safe("SELECT id, ig, scope, ts FROM cis_rollup_runs ORDER BY id DESC LIMIT 20", ())
    )

    findings = []
    score = 100

    mapped_set = {m["safeguard"] for m in mapped if m.get("safeguard")}
    cat_total = len(catalog)
    mapped_count = sum(1 for c in catalog if c.get("safeguard") in mapped_set)
    coverage_pct = round((mapped_count / cat_total) * 100.0, 1) if cat_total > 0 else 100.0

    ig1_total = sum(1 for c in catalog if int(c.get("ig1") or 0) == 1)
    ig1_mapped = sum(1 for c in catalog if int(c.get("ig1") or 0) == 1 and c.get("safeguard") in mapped_set)
    ig1_unmapped = ig1_total - ig1_mapped

    if cat_total > 0 and coverage_pct < 80.0:
        score -= 20 if coverage_pct < 50.0 else 12
        findings.append({
            "severity": "high" if coverage_pct < 50.0 else "medium",
            "code": "CIS_SAFEGUARD_COVERAGE_LOW",
            "coverage_pct": coverage_pct,
            "detail": f"Only {mapped_count}/{cat_total} ({coverage_pct}%) CIS Controls v8 safeguards are mapped to compliance checks.",
            "remediation": "Map remaining CIS v8 safeguards (prioritizing IG1) in cis_ctrl_map.",
        })
    if ig1_unmapped > 0:
        score -= min(20, ig1_unmapped * 4)
        findings.append({
            "severity": "high",
            "code": "CIS_IG1_SAFEGUARDS_UNMAPPED",
            "unmapped_ig1": ig1_unmapped,
            "detail": f"{ig1_unmapped} essential cyber-hygiene CIS IG1 safeguard(s) have no mapped control checks.",
            "remediation": "Achieve 100% CIS Implementation Group 1 (IG1) mapping coverage.",
        })

    stale_rollup = False
    if cat_total > 0 and not runs:
        stale_rollup = True
        score -= 15
        findings.append({
            "severity": "high",
            "code": "CIS_ROLLUP_NEVER_RUN",
            "detail": "CIS Controls v8 catalog is populated but no compliance rollup run has been recorded.",
            "remediation": "Execute a CIS Controls v8 rollup snapshot and schedule monthly refresh.",
        })
    elif runs:
        ts_raw = (runs[0].get("ts") or "").strip()
        if ts_raw:
            try:
                dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                age_d = (now - dt).days
                if age_d > 30:
                    stale_rollup = True
                    score -= 12
                    findings.append({
                        "severity": "medium",
                        "code": "CIS_ROLLUP_STALE",
                        "detail": f"Latest CIS Controls v8 rollup run is {age_d}d old (>30d).",
                        "remediation": "Refresh CIS Controls v8 rollup monthly to maintain continuous monitoring.",
                    })
            except Exception:
                pass

    score = max(0, min(100, score))
    return {
        "audited_at": now.isoformat(),
        "frameworks": ["CIS Critical Security Controls v8", "NIST CSF 2.0", "ISO 27001:2022"],
        "summary": {
            "score": score,
            "grade": "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F"))),
            "catalog_safeguards": cat_total,
            "mapped_safeguards": mapped_count,
            "coverage_pct": coverage_pct,
            "ig1_unmapped": ig1_unmapped,
            "rollup_runs": len(runs),
            "rollup_stale": stale_rollup,
            "findings_count": len(findings),
        },
        "findings": findings,
    }


from fastapi import Request

@router.get("/api/v1/compliance/cis-controls-rollup-audit")
def api_v1_cis_controls_rollup_audit(request: Request, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from app.p4.tenancy import api_auth
    tok = api_auth(request, "compliance:read")
    org_id = tok.get("org_id") if isinstance(tok, dict) else None
    rep = audit_cis_controls_rollup(org_id=org_id)
    if (format or "").lower() == "md":
        s = rep["summary"]
        lines = [
            "# CIS Critical Security Controls v8 Mapping & Rollup Freshness Audit",
            f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
            f"- **Coverage:** {s['mapped_safeguards']}/{s['catalog_safeguards']} ({s['coverage_pct']}%) | **Unmapped IG1:** {s['ig1_unmapped']} | **Rollup Runs:** {s['rollup_runs']}",
            "",
            "## Findings",
        ]
        for f in rep["findings"]:
            lines.append(f"- [{f['severity'].upper()}] `{f['code']}`: {f['detail']}")
        if not rep["findings"]:
            lines.append("- None (compliant)")
        return PlainTextResponse("\n".join(lines))
    return JSONResponse(rep)

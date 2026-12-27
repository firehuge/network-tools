"""Knowledge base + runbooks: versioned markdown articles, tags, links to tickets / assets / findings / changes, suggestions, runbook checklists logged to tickets.

ITSM Phase 2 (ISO/IEC 20000-1:2018 clause 7.5 documented information): audience Internal (staff runbooks, never shown to customers) vs
Self-Service (end-user how-tos, shown in the portal); workflow Draft -> In Review -> Published -> Archived with an append-only review log
(kb_reviews) and a Next Review Date so stale articles are flagged."""
import re, html, datetime as dt
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse
from markupsafe import Markup

class _SafeHTML(Markup):
    """Markup produced by md(): every source line is html.escape()d before the whitelist of tags is added."""
from ..db import q, ex, now
from ..main import user, require, render, audit
from ..main_p2 import go
from . import tenancy as ten

SCHEMA = """
CREATE TABLE IF NOT EXISTS kb_articles(id INTEGER PRIMARY KEY, title TEXT, kind TEXT DEFAULT 'Article', body TEXT, tags TEXT, status TEXT DEFAULT 'Published', owner_group TEXT,
  created TEXT, updated TEXT, who TEXT, views INTEGER DEFAULT 0, source_ticket INTEGER, org_id INTEGER);
CREATE TABLE IF NOT EXISTS kb_versions(id INTEGER PRIMARY KEY, article_id INTEGER, ts TEXT, who TEXT, title TEXT, body TEXT, tags TEXT, note TEXT);
CREATE TABLE IF NOT EXISTS kb_links(article_id INTEGER, kind TEXT, oid INTEGER, who TEXT, ts TEXT, PRIMARY KEY(article_id, kind, oid));
CREATE TABLE IF NOT EXISTS kb_runs(id INTEGER PRIMARY KEY, article_id INTEGER, ticket_id INTEGER, ts TEXT, who TEXT, done INTEGER, total INTEGER, steps TEXT);
CREATE TABLE IF NOT EXISTS kb_reviews(id INTEGER PRIMARY KEY, article_id INTEGER NOT NULL, ts TEXT NOT NULL, who TEXT, action TEXT, from_status TEXT, to_status TEXT, note TEXT);
"""
AUDIENCES = ["Internal", "Self-Service"]
STATUSES = ["Draft", "In Review", "Published", "Archived"]
REVIEW_DAYS = 365
_MIGRATED = []
KINDS = {"ticket": ("tickets", "title"), "asset": ("assets", "name"), "finding": ("findings", "title"), "change": ("changes", "title")}
_KIND_EXISTS_SQL = {
    "ticket": "SELECT 1 FROM tickets WHERE id=?",
    "asset": "SELECT 1 FROM assets WHERE id=?",
    "finding": "SELECT 1 FROM findings WHERE id=?",
    "change": "SELECT 1 FROM changes WHERE id=?",
}
_KIND_LABEL_SQL = {
    "ticket": "SELECT title label FROM tickets WHERE id=?",
    "asset": "SELECT name label FROM assets WHERE id=?",
    "finding": "SELECT title label FROM findings WHERE id=?",
    "change": "SELECT title label FROM changes WHERE id=?",
}
router = APIRouter()
STOP = set("the a an and or of to in on for with is are be was this that from by at as it not no new open fix issue error down up please".split())

def migrate():
    """Idempotent: audience / review columns, Retired -> Archived, existing Articles default to Self-Service (Runbooks stay Internal), append-only review log."""
    from ..db import conn
    with conn() as c:
        have = {r[1] for r in c.execute("PRAGMA table_info(kb_articles)")}
        for k, ty in (("org_id", "INTEGER"), ("audience", "TEXT"), ("next_review", "TEXT"), ("reviewed_by", "TEXT"), ("approved_by", "TEXT")):
            if k not in have: c.execute(f"ALTER TABLE kb_articles ADD COLUMN {k} {ty}")
        c.execute("UPDATE kb_articles SET audience=CASE WHEN kind='Runbook' THEN 'Internal' ELSE 'Self-Service' END WHERE audience IS NULL")
        c.execute("UPDATE kb_articles SET status='Archived' WHERE status='Retired'")
        c.execute("CREATE TABLE IF NOT EXISTS kb_reviews(id INTEGER PRIMARY KEY, article_id INTEGER NOT NULL, ts TEXT NOT NULL, who TEXT, action TEXT, from_status TEXT, to_status TEXT, note TEXT)")
        c.execute("DROP TRIGGER IF EXISTS kb_reviews_noupd"); c.execute("CREATE TRIGGER kb_reviews_noupd BEFORE UPDATE ON kb_reviews BEGIN SELECT RAISE(ABORT, 'kb_reviews is append-only'); END")
        c.execute("DROP TRIGGER IF EXISTS kb_reviews_nodel"); c.execute("CREATE TRIGGER kb_reviews_nodel BEFORE DELETE ON kb_reviews BEGIN SELECT RAISE(ABORT, 'kb_reviews is append-only'); END")
    _MIGRATED.append(1)

def _migrate_cols():
    if not _MIGRATED:
        try: migrate()
        except Exception: pass

def _cust(u): return __import__("app.nav", fromlist=["is_customer_only"]).is_customer_only(u)
def _no_cust(u):
    if _cust(u): raise HTTPException(403, "Knowledge base authoring is for IT staff")
def _visible(u, a):
    """Customers only ever see Published Self-Service articles (404 otherwise, never a hint that an internal one exists)."""
    if not a or (_cust(u) and not (a.get("status") == "Published" and a.get("audience") == "Self-Service")): raise HTTPException(404)
    return a
def review_log(aid, who, action, frm, to, note=""):
    ex("INSERT INTO kb_reviews(article_id, ts, who, action, from_status, to_status, note) VALUES(?,?,?,?,?,?,?)", (aid, now(), who, action, frm, to, (note or "")[:1000]))
def is_stale(a):
    a = dict(a or {}); nr = a.get("next_review")
    return bool(nr) and a.get("status") == "Published" and str(nr)[:10] < dt.date.today().isoformat()

def _orgs_for(u):
    if u.get("is_platform_admin"):
        return ten.q_raw("SELECT id, name FROM orgs ORDER BY name")
    sc = ten.scope_for_user(u["username"])
    if not isinstance(sc, dict): return []
    allowed = sc.get("allowed") or set()
    return [o for o in ten.q_raw("SELECT id, name FROM orgs ORDER BY name") if o["id"] in allowed]

def _require_article_write(u, a):
    ten.object_or_404(a)
    if not u.get("is_platform_admin"):
        ten.require_org_access(u, a.get("org_id"), write=True)
    return a

# ---------- safe markdown (escape first; only a small whitelist of constructs is produced) ----------
def _inline(s):
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"(?<![\w*])\*([^*\s][^*]*)\*(?!\w)", r"<i>\1</i>", s)
    s = re.sub(r"\[([^\]]+)\]\(((?:https?://|/)[^\s)\"'<>]*)\)", r'<a href="\2" rel="noopener noreferrer">\1</a>', s)
    s = re.sub(r"(^|\s)#(ticket|asset|finding|change)-(\d+)", lambda m: f'{m.group(1)}<a href="/{KINDS[m.group(2)][0]}/{m.group(3)}">#{m.group(2)}-{m.group(3)}</a>', s)
    return s

def md(text, step_boxes=False):
    out, inlist, code, step = [], None, False, 0
    def close():
        nonlocal inlist
        if inlist: out.append(f"</{inlist}>"); inlist = None
    for raw in (text or "").replace("\r\n", "\n").split("\n"):
        if raw.strip().startswith("```"):
            close(); out.append("</pre>" if code else '<pre class="log">'); code = not code; continue
        if code: out.append(html.escape(raw)); continue
        l = html.escape(raw, quote=True)
        m = re.match(r"(#{1,4}) (.*)", l)
        if m: close(); n = len(m.group(1)) + 1; out.append(f"<h{n}>{_inline(m.group(2))}</h{n}>"); continue
        m = re.match(r"\s*[-*] \[( |x|X)\] (.*)", l)
        if m:
            if inlist != "ul": close(); out.append('<ul class="steps">'); inlist = "ul"
            step += 1; chk = " checked" if m.group(1).lower() == "x" else ""
            box = f'<input type="checkbox" name="step" value="{step}"{chk}>' if step_boxes else f'<input type="checkbox" disabled{chk}>'
            out.append(f"<li><label>{box} {_inline(m.group(2))}</label></li>"); continue
        m = re.match(r"\s*([-*]|\d+\.) (.*)", l)
        if m:
            t = "ol" if m.group(1)[0].isdigit() else "ul"
            if inlist != t: close(); out.append(f"<{t}>"); inlist = t
            out.append(f"<li>{_inline(m.group(2))}</li>"); continue
        close()
        if l.startswith("&gt; "): out.append(f"<blockquote>{_inline(l[5:])}</blockquote>")
        elif l.strip() in ("---", "***"): out.append("<hr>")
        elif l.strip(): out.append(f"<p>{_inline(l)}</p>")
    close()
    if code: out.append("</pre>")
    return _SafeHTML("\n".join(out))

def steps(text): return [re.sub(r"\s*[-*] \[[ xX]\] ", "", l).strip() for l in (text or "").splitlines() if re.match(r"\s*[-*] \[[ xX]\] ", l)]

def words(s): return {w for w in re.findall(r"[a-z0-9][a-z0-9\-.]{2,}", (s or "").lower()) if w not in STOP}

def suggest(text, exclude=(), n=5, cust=False):
    ws = words(text)
    if not ws: return []
    scored = []
    _migrate_cols()
    rows_pub = (
        q("SELECT id, title, kind, tags, body, audience FROM kb_articles WHERE status='Published' AND audience='Self-Service'")
        if cust else
        q("SELECT id, title, kind, tags, body, audience FROM kb_articles WHERE status='Published'")
    )
    for a in rows_pub:
        if a["id"] in exclude: continue
        tw, gw, bw = words(a["title"]), words((a["tags"] or "").replace(",", " ")), words(a["body"][:4000])
        s = 3 * len(ws & tw) + 3 * len(ws & gw) + 0.5 * len(ws & bw)
        if s >= 3: scored.append((s, a))
    return [dict(id=a["id"], title=a["title"], kind=a["kind"], audience=a.get("audience"), score=s) for s, a in sorted(scored, key=lambda x: -x[0])[:n]]

def panel(kind, oid, text="", cust=False):
    """Ticket / record KB panel: linked + auto-suggested articles (title, service names, tags). Customers see Self-Service only."""
    _migrate_cols()
    linked = (
        q("SELECT a.id, a.title, a.kind, a.audience FROM kb_links l JOIN kb_articles a ON a.id=l.article_id WHERE l.kind=? AND l.oid=? AND a.audience='Self-Service' AND a.status='Published' ORDER BY a.title", (kind, oid))
        if cust else
        q("SELECT a.id, a.title, a.kind, a.audience FROM kb_links l JOIN kb_articles a ON a.id=l.article_id WHERE l.kind=? AND l.oid=? ORDER BY a.title", (kind, oid))
    )
    if kind == "ticket":
        try: text = (text or "") + " " + " ".join(s["name"] for s in q("SELECT s.name FROM service_links l JOIN services s ON s.id=l.service_id WHERE l.kind='ticket' AND l.ref_id=?", (oid,)))
        except Exception: pass
    return {"kind": kind, "oid": oid, "linked": linked, "suggested": suggest(text, {a["id"] for a in linked}, cust=cust),
            "all": [] if cust else q("SELECT id, title, kind FROM kb_articles WHERE status='Published' ORDER BY lower(title)")}

def _version(aid, who, note):
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    ex("INSERT INTO kb_versions(article_id,ts,who,title,body,tags,note) VALUES(?,?,?,?,?,?,?)", (aid, now(), who, a["title"], a["body"], a["tags"], note))

# ---------- routes ----------
@router.get("/kb", response_class=HTMLResponse)
def kb_home(request: Request, s: str = "", tag: str = "", kind: str = "", msg: str = "", org: int = 0, aud: str = "", stale: str = "", st: str = "", u=Depends(user)):
    _migrate_cols()
    cust = _cust(u)
    if cust:
        rows = q("SELECT id, title, kind, tags, status, updated, who, views, org_id, audience, next_review, (SELECT COUNT(*) FROM kb_links l WHERE l.article_id=kb_articles.id) nlinks FROM kb_articles WHERE status='Published' AND audience='Self-Service' ORDER BY updated DESC")
    elif st in STATUSES:
        rows = q("SELECT id, title, kind, tags, status, updated, who, views, org_id, audience, next_review, (SELECT COUNT(*) FROM kb_links l WHERE l.article_id=kb_articles.id) nlinks FROM kb_articles WHERE status=? ORDER BY updated DESC", (st,))
    else:
        rows = q("SELECT id, title, kind, tags, status, updated, who, views, org_id, audience, next_review, (SELECT COUNT(*) FROM kb_links l WHERE l.article_id=kb_articles.id) nlinks FROM kb_articles WHERE (status IN ('Published','In Review') OR who=?) ORDER BY updated DESC", (u["username"],))
    if aud in AUDIENCES and not cust: rows = [r for r in rows if r.get("audience") == aud]
    if stale and not cust:
        today_iso = dt.date.today().isoformat()
        rows = [r for r in rows if r.get("status") == "Published" and r.get("next_review") and r["next_review"][:10] < today_iso]
    if kind: rows = [r for r in rows if r.get("kind") == kind]
    if tag: rows = [r for r in rows if f",{tag}," in f",{(r.get('tags') or '').replace(' ', '')},"]
    if org and u.get("is_platform_admin"):
        rows = [r for r in rows if r.get("org_id") == org]
    if s:
        ws = words(s) or {s.lower()}
        full_rows = (
            q("SELECT id, title, tags, body FROM kb_articles WHERE status='Published' AND audience='Self-Service'")
            if cust else
            q("SELECT id, title, tags, body FROM kb_articles")
        )
        full = {a["id"]: a for a in full_rows}
        sc = {r["id"]: sum(3 * (w in (full[r["id"]]["title"] or "").lower()) + 2 * (w in (full[r["id"]]["tags"] or "").lower()) + (w in (full[r["id"]]["body"] or "").lower()) for w in ws) for r in rows if r["id"] in full}
        rows = sorted([r for r in rows if sc.get(r["id"])], key=lambda r: -sc[r["id"]])
    tag_rows = (
        q("SELECT tags FROM kb_articles WHERE status='Published' AND audience='Self-Service'")
        if cust else
        q("SELECT tags FROM kb_articles WHERE status='Published'")
    )
    tags = sorted({t.strip() for r in tag_rows for t in (r["tags"] or "").split(",") if t.strip()})
    n_stale = 0 if cust else q("SELECT COUNT(*) n FROM kb_articles WHERE status='Published' AND next_review IS NOT NULL AND substr(next_review,1,10) < ?", (dt.date.today().isoformat(),), one=True)["n"]
    n_review = 0 if cust else q("SELECT COUNT(*) n FROM kb_articles WHERE status='In Review'", one=True)["n"]
    return render(request, "kb.html", u, rows=rows, s=s, tag=tag, kind=kind, tags=tags, msg=msg, orgs=_orgs_for(u), filter_org=org or 0, aud=aud, stale=stale, st=st,
                  audiences=AUDIENCES, statuses=STATUSES, n_stale=n_stale, n_review=n_review, cust=cust, kb_stale=is_stale)

@router.get("/kb/new", response_class=HTMLResponse)
def kb_new(request: Request, kind: str = "Article", link_kind: str = "", link_id: int = 0, u=Depends(user)):
    _no_cust(u)
    tpl = ("## When to use\n\n## Prerequisites\n\n## Steps\n- [ ] step one\n- [ ] step two\n\n## Verify\n\n## Rollback\n" if kind == "Runbook"
           else "## Symptoms\n\n## Cause\n\n## Resolution\n")
    return render(request, "kb_edit.html", u, a={"id": 0, "title": "", "kind": kind, "body": tpl, "tags": "", "status": "Draft", "owner_group": "", "audience": "Internal",
               "next_review": (dt.date.today() + dt.timedelta(days=REVIEW_DAYS)).isoformat()}, link_kind=link_kind, link_id=link_id, audiences=AUDIENCES, statuses=STATUSES, orgs=_orgs_for(u))

@router.post("/kb/from-ticket/{tid}")
def kb_from_ticket(tid: int, u=Depends(user)):
    """1-click "Create KB from resolved ticket": Draft (Internal) article pre-filled from the summary + resolution notes, same customer as the ticket."""
    _no_cust(u); _migrate_cols()
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    if not t: raise HTTPException(404)
    if t.get("org_id") is not None and not u.get("is_platform_admin"): ten.require_org_access(u, t["org_id"], write=True)
    notes = q("SELECT ts, author, note, kind FROM ticket_notes WHERE ticket_id=? ORDER BY id", (tid,))
    res = [n["note"] for n in notes if (n["kind"] or "") != "system" and (n["note"] or "").strip()]
    k = t.get("ticket_key") or f"#{tid}"
    body = (f"## Symptoms\n{t['description'] or ''}\n\n## Cause\n\n## Resolution\n" + ("\n".join(f"- {x}" for x in res) or "- ") +
            f"\n\n## Source\nCaptured from #ticket-{tid} ({k}).\n")
    aid = ex("INSERT INTO kb_articles(title,kind,body,tags,status,owner_group,created,updated,who,source_ticket,org_id,audience,next_review) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
             (t["title"], "Article", body, (t["group_name"] or "").lower(), "Draft", t["group_name"], now(), now(), u["username"], tid, t.get("org_id"), "Internal",
              (dt.date.today() + dt.timedelta(days=REVIEW_DAYS)).isoformat()))
    _version(aid, u["username"], f"drafted from ticket #{tid}"); review_log(aid, u["username"], "draft", None, "Draft", f"from ticket {k}")
    ex("INSERT OR IGNORE INTO kb_links(article_id,kind,oid,who,ts) VALUES(?,?,?,?,?)", (aid, "ticket", tid, u["username"], now()))
    audit(u, f"KB draft #{aid} from ticket #{tid}"); return go(f"/kb/a/{aid}/edit", "Draft created from the ticket — edit and publish")

@router.post("/kb/save")
def kb_save(u=Depends(user), id: int = Form(0), title: str = Form(...), kind: str = Form("Article"), body: str = Form(""), tags: str = Form(""), status: str = Form("Published"),
            owner_group: str = Form(""), note: str = Form(""), link_kind: str = Form(""), link_id: int = Form(0), org_id: str = Form(""),
            audience: str = Form(""), next_review: str = Form("")):
    _no_cust(u); _migrate_cols()
    kind = kind if kind in ("Article", "Runbook") else "Article"
    status = "Archived" if status == "Retired" else status if status in STATUSES else "Published"
    if next_review:
        try: next_review = dt.date.fromisoformat(next_review[:10]).isoformat()
        except ValueError: raise HTTPException(400, "Next review date must be YYYY-MM-DD")
    tags = ",".join(dict.fromkeys(t.strip().lower() for t in tags.split(",") if t.strip()))
    if id:
        a = q("SELECT * FROM kb_articles WHERE id=?", (id,), one=True)
        _require_article_write(u, a)
        aud = audience if audience in AUDIENCES else (a.get("audience") or "Internal"); nr = next_review or a.get("next_review")
        if a["body"] == body and a["title"] == title and a["tags"] == tags and a["status"] == status and a["kind"] == kind and (a["owner_group"] or "") == owner_group and a.get("audience") == aud and a.get("next_review") == nr:
            return go(f"/kb/a/{id}", "No changes")
        ex("UPDATE kb_articles SET title=?, kind=?, body=?, tags=?, status=?, owner_group=?, updated=?, who=?, audience=?, next_review=? WHERE id=?", (title, kind, body, tags, status, owner_group, now(), u["username"], aud, nr, id))
        if status != a["status"]: review_log(id, u["username"], "edit", a["status"], status, note)
    else:
        oid = ten.require_create_org(u, org_id) if not u.get("is_platform_admin") else (int(org_id) if str(org_id).isdigit() else None)
        if not u.get("is_platform_admin") and oid is None:
            raise HTTPException(400, "org_id is required")
        aud = audience if audience in AUDIENCES else ("Internal" if kind == "Runbook" else "Self-Service")
        id = ex("INSERT INTO kb_articles(title,kind,body,tags,status,owner_group,created,updated,who,org_id,audience,next_review) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (title, kind, body, tags, status, owner_group, now(), now(), u["username"], oid, aud, next_review or (dt.date.today() + dt.timedelta(days=REVIEW_DAYS)).isoformat()))
        review_log(id, u["username"], "create", None, status, note)
    _version(id, u["username"], note or ("created" if not q("SELECT 1 FROM kb_versions WHERE article_id=?", (id,)) else "edited"))
    if link_kind in KINDS and link_id:
        if not q(_KIND_EXISTS_SQL[link_kind], (link_id,)):
            return go(f"/kb/a/{id}", f"Linked {link_kind} #{link_id} not found / out of scope")
        ex("INSERT OR IGNORE INTO kb_links(article_id,kind,oid,who,ts) VALUES(?,?,?,?,?)", (id, link_kind, link_id, u["username"], now()))
    audit(u, f"KB #{id} saved ({status})"); return go(f"/kb/a/{id}", "Saved")

def _linked_objs(aid):
    out = []
    for l in q("SELECT * FROM kb_links WHERE article_id=? ORDER BY kind, oid", (aid,)):
        tb, _ = KINDS.get(l["kind"], (None, None))
        lsql = _KIND_LABEL_SQL.get(l["kind"])
        o = q(lsql, (l["oid"],), one=True) if lsql else None
        out.append(dict(l, label=(o or {}).get("label") or "(deleted)", url=f"/{tb}/{l['oid']}"))
    return out

@router.get("/kb/a/{aid}", response_class=HTMLResponse)
def kb_view(request: Request, aid: int, ticket: int = 0, msg: str = "", u=Depends(user)):
    _migrate_cols()
    a = _visible(u, q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True))
    ex("UPDATE kb_articles SET views=views+1 WHERE id=?", (aid,))
    runs = q("SELECT * FROM kb_runs WHERE article_id=? ORDER BY id DESC LIMIT 20", (aid,))
    return render(request, "kb_view.html", u, a=a, html=md(a["body"], step_boxes=a["kind"] == "Runbook"), links=_linked_objs(aid), runs=runs, ticket=ticket,
                  nver=q("SELECT COUNT(*) n FROM kb_versions WHERE article_id=?", (aid,), one=True)["n"], kinds=KINDS, related=suggest(a["title"] + " " + (a["tags"] or "").replace(",", " "), {aid}, 4, cust=_cust(u)), msg=msg,
                  cust=_cust(u), reviews=q("SELECT * FROM kb_reviews WHERE article_id=? ORDER BY id DESC", (aid,)), stale=is_stale(a))

@router.get("/kb/a/{aid}/edit", response_class=HTMLResponse)
def kb_edit(request: Request, aid: int, msg: str = "", u=Depends(user)):
    _no_cust(u); _migrate_cols()
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    return render(request, "kb_edit.html", u, a=a, link_kind="", link_id=0, msg=msg, orgs=_orgs_for(u), audiences=AUDIENCES, statuses=STATUSES)

@router.get("/kb/a/{aid}/history", response_class=HTMLResponse)
def kb_history(request: Request, aid: int, v: int = 0, u=Depends(user)):
    _no_cust(u)
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    vs = q("SELECT id, ts, who, title, note, length(body) size FROM kb_versions WHERE article_id=? ORDER BY id DESC", (aid,))
    diff = None
    if v:
        import difflib
        cur = q("SELECT * FROM kb_versions WHERE id=? AND article_id=?", (v, aid), one=True); prev = q("SELECT * FROM kb_versions WHERE article_id=? AND id<? ORDER BY id DESC LIMIT 1", (aid, v), one=True)
        if cur: diff = list(difflib.unified_diff(((prev or {}).get("body") or "").splitlines(), cur["body"].splitlines(), "previous", f"version {v}", lineterm=""))
    return render(request, "kb_history.html", u, a=a, vs=vs, v=v, diff=diff)

@router.post("/kb/a/{aid}/restore/{vid}")
def kb_restore(aid: int, vid: int, u=Depends(user)):
    _no_cust(u)
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    _require_article_write(u, a)
    v = q("SELECT * FROM kb_versions WHERE id=? AND article_id=?", (vid, aid), one=True)
    if not v: raise HTTPException(404)
    ex("UPDATE kb_articles SET title=?, body=?, tags=?, updated=?, who=? WHERE id=?", (v["title"], v["body"], v["tags"], now(), u["username"], aid))
    _version(aid, u["username"], f"restored version #{vid}"); audit(u, f"KB #{aid} restored to version #{vid}"); return go(f"/kb/a/{aid}", f"Restored version #{vid}")

@router.post("/kb/link")
def kb_link(request: Request, u=Depends(user), article_id: int = Form(...), kind: str = Form(...), oid: int = Form(...), back: str = Form("")):
    _no_cust(u)
    if kind not in KINDS: raise HTTPException(400)
    a = q("SELECT * FROM kb_articles WHERE id=?", (article_id,), one=True)
    _require_article_write(u, a)
    if not q(_KIND_EXISTS_SQL[kind], (oid,)): return go(back or f"/kb/a/{article_id}", f"No such {kind} #{oid} (or out of scope)")
    ex("INSERT OR IGNORE INTO kb_links(article_id,kind,oid,who,ts) VALUES(?,?,?,?,?)", (article_id, kind, oid, u["username"], now()))
    if kind == "ticket":
        from ..main_p3 import _sysnote; _sysnote(oid, u["username"], f"linked KB article #{article_id}")
    audit(u, f"KB #{article_id} linked to {kind} #{oid}"); return go(back if back.startswith("/") else f"/kb/a/{article_id}", "Linked")

@router.post("/kb/unlink")
def kb_unlink(u=Depends(user), article_id: int = Form(...), kind: str = Form(...), oid: int = Form(...), back: str = Form("")):
    _no_cust(u)
    a = q("SELECT * FROM kb_articles WHERE id=?", (article_id,), one=True)
    _require_article_write(u, a)
    ex("DELETE FROM kb_links WHERE article_id=? AND kind=? AND oid=?", (article_id, kind, oid)); audit(u, f"KB #{article_id} unlinked from {kind} #{oid}")
    return go(back if back.startswith("/") else f"/kb/a/{article_id}", "Unlinked")

@router.post("/kb/a/{aid}/run")
async def kb_run(request: Request, aid: int, u=Depends(user)):
    _no_cust(u)
    form = await request.form(); a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    _require_article_write(u, a)
    tid = int(form.get("ticket_id") or 0); st = steps(a["body"]); done = sorted({int(x) for x in form.getlist("step") if str(x).isdigit() and 0 < int(x) <= len(st)})
    if not tid or not q("SELECT 1 FROM tickets WHERE id=?", (tid,)): return go(f"/kb/a/{aid}", "Enter the ticket number this runbook was run for")
    lines = [f"{'[x]' if i in done else '[ ]'} {i}. {s}" for i, s in enumerate(st, 1)]
    ex("INSERT INTO kb_runs(article_id,ticket_id,ts,who,done,total,steps) VALUES(?,?,?,?,?,?,?)", (aid, tid, now(), u["username"], len(done), len(st), "\n".join(lines)))
    ex("INSERT OR IGNORE INTO kb_links(article_id,kind,oid,who,ts) VALUES(?,?,?,?,?)", (aid, "ticket", tid, u["username"], now()))
    from ..main_p3 import _sysnote
    _sysnote(tid, u["username"], f"Runbook #{aid} '{a['title']}' executed: {len(done)}/{len(st)} steps\n" + "\n".join(lines) + (f"\nNotes: {form.get('notes')}" if form.get("notes") else ""))
    audit(u, f"runbook #{aid} run on ticket #{tid} ({len(done)}/{len(st)})"); return go(f"/tickets/{tid}", f"Runbook logged to ticket: {len(done)}/{len(st)} steps")

@router.get("/kb/a/{aid}/export")
def kb_export(aid: int, u=Depends(user)):
    """Download article markdown (tenant-scoped)."""
    from fastapi.responses import PlainTextResponse
    _migrate_cols()
    a = _visible(u, q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True))
    body = f"# {a['title']}\n\n{a['body'] or ''}\n"
    return PlainTextResponse(body, headers={"Content-Disposition": f'attachment; filename="kb-{aid}.md"'})

@router.post("/kb/a/{aid}/delete")
def kb_delete(aid: int, u=Depends(user)):
    _no_cust(u)
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    _require_article_write(u, a)
    ex("DELETE FROM kb_runs WHERE article_id=?", (aid,))
    ex("DELETE FROM kb_links WHERE article_id=?", (aid,))
    ex("DELETE FROM kb_versions WHERE article_id=?", (aid,))
    ex("DELETE FROM kb_articles WHERE id=?", (aid,))
    audit(u, f"KB #{aid} deleted"); return go("/kb", "Article deleted")

# ---------- review workflow (Draft -> In Review -> Published -> Archived) ----------
FLOW = {"submit": (("Draft",), "In Review"), "approve": (("In Review",), "Published"), "reject": (("In Review",), "Draft"),
        "archive": (("Published", "Draft", "In Review"), "Archived"), "restore": (("Archived",), "Draft"), "reviewed": (("Published",), "Published")}

@router.post("/kb/a/{aid}/workflow")
def kb_workflow(aid: int, u=Depends(user), action: str = Form(...), note: str = Form(""), next_review: str = Form("")):
    """Explicit review / approval trail. Approval needs a second person (separation of duties) unless a global administrator approves."""
    _no_cust(u); _migrate_cols()
    a = _require_article_write(u, q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True))
    if action not in FLOW: raise HTTPException(400, "Unknown action")
    frm, to = FLOW[action]
    if a["status"] not in frm: return go(f"/kb/a/{aid}", f"Cannot {action} an article that is {a['status']}")
    ts_now = now()
    if action == "submit":
        ex("UPDATE kb_articles SET status=?, updated=?, reviewed_by=NULL WHERE id=?", (to, ts_now, aid))
    elif action in ("approve", "reviewed"):
        last_sub = q("SELECT who FROM kb_reviews WHERE article_id=? AND action IN ('submit','create','draft','edit') ORDER BY id DESC LIMIT 1", (aid,), one=True)
        author = (last_sub or {}).get("who") or a.get("who")
        if action == "approve" and author == u["username"] and not u.get("is_platform_admin"):
            return go(f"/kb/a/{aid}", "A different reviewer must approve this article (separation of duties)")
        try: nr = dt.date.fromisoformat(next_review[:10]).isoformat() if next_review else (dt.date.today() + dt.timedelta(days=REVIEW_DAYS)).isoformat()
        except ValueError: raise HTTPException(400, "Next review date must be YYYY-MM-DD")
        ex("UPDATE kb_articles SET status=?, updated=?, next_review=?, approved_by=?, reviewed_by=? WHERE id=?", (to, ts_now, nr, u["username"], u["username"], aid))
    else:
        ex("UPDATE kb_articles SET status=?, updated=? WHERE id=?", (to, ts_now, aid))
    review_log(aid, u["username"], action, a["status"], to, note); _version(aid, u["username"], f"{action}: {a['status']} -> {to}")
    audit(u, f"KB #{aid} {action} ({a['status']} -> {to})")
    return go(f"/kb/a/{aid}", {"submit": "Submitted for review", "approve": "Approved and published", "reject": "Sent back to draft", "archive": "Archived",
                               "restore": "Restored as a draft", "reviewed": "Review recorded — next review date reset"}[action])

@router.post("/kb/a/{aid}/share/{tid}")
def kb_share(aid: int, tid: int, u=Depends(user)):
    """Attach an article to a ticket; Self-Service articles are also shared with the requester as a customer-visible note."""
    _no_cust(u); _migrate_cols()
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    if not a or not t: raise HTTPException(404)
    if t.get("org_id") is not None and not u.get("is_platform_admin"): ten.require_org_access(u, t["org_id"], write=True)
    ex("INSERT OR IGNORE INTO kb_links(article_id,kind,oid,who,ts) VALUES(?,?,?,?,?)", (aid, "ticket", tid, u["username"], now()))
    if a.get("status") == "Published" and a.get("audience") == "Self-Service":
        ex("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,?,?,?,?,?)", (tid, now(), u["username"], f"Suggested help article: {a['title']} — /portal/kb/{aid}", "note", "customer"))
        msg = "Article attached and shared with the requester"
    else:
        from ..main_p3 import _sysnote; _sysnote(tid, u["username"], f"attached internal KB article #{aid}"); msg = "Internal article attached (not visible to the requester)"
    audit(u, f"KB #{aid} shared to ticket #{tid}"); return go(f"/tickets/{tid}#tab-related", msg)

JINJA = {"kb_panel": panel, "kb_md": md, "kb_stale": is_stale}


# ── Pillar 149: Knowledge Base & Operational Runbook Currency Hygiene ─────────

def audit_kb_runbook_currency(*, top_n: int = 25) -> dict:
    """Audit kb_articles and kb_runs for stale published articles (>180d), articles missing owner_group, and incomplete runbook executions."""
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    stale_cutoff = (now - timedelta(days=180)).isoformat()
    try:
        arts = [dict(r) for r in q("SELECT id, title, kind, status, owner_group, updated FROM kb_articles LIMIT 500")]
    except Exception:
        arts = []
    try:
        runs = [dict(r) for r in q("SELECT id, article_id, done, total FROM kb_runs ORDER BY id DESC LIMIT 500")]
    except Exception:
        runs = []
    stale = [a for a in arts if (a.get("status") or "").lower() == "published" and (a.get("updated") or "") and (a.get("updated") or "") < stale_cutoff]
    unowned = [a for a in arts if (a.get("status") or "").lower() == "published" and not (a.get("owner_group") or "").strip()]
    incomplete_runs = [r for r in runs if int(r.get("total") or 0) > 0 and int(r.get("done") or 0) < int(r.get("total") or 0)]
    findings = []
    for a in stale[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "kb_article_stale",
            "article_id": a.get("id"),
            "detail": f"Published KB {a.get('kind')} '{a.get('title')}' (#{a.get('id')}) has not been reviewed since {a.get('updated')}.",
        })
    for a in unowned[:top_n]:
        findings.append({
            "severity": "low",
            "category": "kb_article_missing_owner_group",
            "article_id": a.get("id"),
            "detail": f"Published KB '{a.get('title')}' (#{a.get('id')}) has no owner_group assigned.",
        })
    for r in incomplete_runs[:top_n]:
        findings.append({
            "severity": "medium",
            "category": "kb_runbook_execution_incomplete",
            "run_id": r.get("id"),
            "detail": f"Runbook execution #{r.get('id')} (article #{r.get('article_id')}) completed only {r.get('done')}/{r.get('total')} steps.",
        })
    score = 100
    score -= min(40, len(stale) * 15)
    score -= min(30, len(incomplete_runs) * 15)
    score -= min(30, len(unowned) * 10)
    score = max(0, score)
    grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))
    return {
        "schema": "mmit.compliance.kb_runbook_currency.v1",
        "generated_at": now_iso,
        "score": score,
        "grade": grade,
        "summary": {
            "total_articles": len(arts),
            "stale_published_articles": len(stale),
            "unowned_published_articles": len(unowned),
            "incomplete_runbook_runs": len(incomplete_runs),
        },
        "findings": findings[:top_n],
        "findings_count": len(findings),
    }


@router.get("/api/v1/compliance/kb-runbook-currency-audit")
def api_kb_runbook_currency_audit(request: Request, top_n: int = 25, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from . import tenancy as _ten
    _ten.api_auth(request, "compliance:read")
    data = audit_kb_runbook_currency(top_n=max(1, min(int(top_n), 200)))
    if (format or "").lower() == "md":
        sm = data["summary"]
        lines = [
            f"# Knowledge Base & Operational Runbook Currency ({data['grade']} / {data['score']})",
            f"- Articles: {sm['total_articles']} (stale {sm['stale_published_articles']}, unowned {sm['unowned_published_articles']}) | Incomplete Runbook Runs: {sm['incomplete_runbook_runs']}",
        ]
        for f in data["findings"]:
            lines.append(f"- [{f['severity'].upper()}] {f['detail']}")
        return PlainTextResponse("\n".join(lines) + "\n", media_type="text/markdown")
    return JSONResponse(data)

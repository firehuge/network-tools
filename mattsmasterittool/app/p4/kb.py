"""Knowledge base + runbooks: versioned markdown articles, tags, links to tickets / assets / findings / changes, suggestions, runbook checklists logged to tickets."""
import re, html, datetime as dt
from fastapi import APIRouter, Request, Form, HTTPException, Depends
from fastapi.responses import HTMLResponse
from markupsafe import Markup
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
"""
KINDS = {"ticket": ("tickets", "title"), "asset": ("assets", "name"), "finding": ("findings", "title"), "change": ("changes", "title")}
router = APIRouter()
STOP = set("the a an and or of to in on for with is are be was this that from by at as it not no new open fix issue error down up please".split())

def _migrate_cols():
    try: ten._ensure_col("kb_articles", "org_id", "INTEGER")
    except Exception: pass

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
    return Markup("\n".join(out))

def steps(text): return [re.sub(r"\s*[-*] \[[ xX]\] ", "", l).strip() for l in (text or "").splitlines() if re.match(r"\s*[-*] \[[ xX]\] ", l)]

def words(s): return {w for w in re.findall(r"[a-z0-9][a-z0-9\-.]{2,}", (s or "").lower()) if w not in STOP}

def suggest(text, exclude=(), n=5):
    ws = words(text)
    if not ws: return []
    scored = []
    for a in q("SELECT id, title, kind, tags, body FROM kb_articles WHERE status='Published'"):
        if a["id"] in exclude: continue
        tw, gw, bw = words(a["title"]), words((a["tags"] or "").replace(",", " ")), words(a["body"][:4000])
        s = 3 * len(ws & tw) + 3 * len(ws & gw) + 0.5 * len(ws & bw)
        if s >= 3: scored.append((s, a))
    return [dict(id=a["id"], title=a["title"], kind=a["kind"], score=s) for s, a in sorted(scored, key=lambda x: -x[0])[:n]]

def panel(kind, oid, text=""):
    linked = q("SELECT a.id, a.title, a.kind FROM kb_links l JOIN kb_articles a ON a.id=l.article_id WHERE l.kind=? AND l.oid=? ORDER BY a.title", (kind, oid))
    return {"kind": kind, "oid": oid, "linked": linked, "suggested": suggest(text, {a["id"] for a in linked}),
            "all": q("SELECT id, title, kind FROM kb_articles WHERE status='Published' ORDER BY title")}

def _version(aid, who, note):
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    ex("INSERT INTO kb_versions(article_id,ts,who,title,body,tags,note) VALUES(?,?,?,?,?,?,?)", (aid, now(), who, a["title"], a["body"], a["tags"], note))

# ---------- routes ----------
@router.get("/kb", response_class=HTMLResponse)
def kb_home(request: Request, s: str = "", tag: str = "", kind: str = "", msg: str = "", org: int = 0, u=Depends(user)):
    _migrate_cols()
    W, A = ["(status='Published' OR who=?)"], [u["username"]]
    if kind: W.append("kind=?"); A.append(kind)
    if tag: W.append("(','||replace(tags,' ','')||',') LIKE ?"); A.append(f"%,{tag},%")
    rows = q(f"SELECT id, title, kind, tags, status, updated, who, views, org_id, (SELECT COUNT(*) FROM kb_links l WHERE l.article_id=kb_articles.id) nlinks FROM kb_articles WHERE {' AND '.join(W)} ORDER BY updated DESC", tuple(A))
    if org and u.get("is_platform_admin"):
        rows = [r for r in rows if r.get("org_id") == org]
    if s:
        ws = words(s) or {s.lower()}
        full = {a["id"]: a for a in q("SELECT id, title, tags, body FROM kb_articles")}
        sc = {r["id"]: sum(3 * (w in (full[r["id"]]["title"] or "").lower()) + 2 * (w in (full[r["id"]]["tags"] or "").lower()) + (w in (full[r["id"]]["body"] or "").lower()) for w in ws) for r in rows if r["id"] in full}
        rows = sorted([r for r in rows if sc.get(r["id"])], key=lambda r: -sc[r["id"]])
    tags = sorted({t.strip() for r in q("SELECT tags FROM kb_articles WHERE status='Published'") for t in (r["tags"] or "").split(",") if t.strip()})
    return render(request, "kb.html", u, rows=rows, s=s, tag=tag, kind=kind, tags=tags, msg=msg, orgs=_orgs_for(u), filter_org=org or 0)

@router.get("/kb/new", response_class=HTMLResponse)
def kb_new(request: Request, kind: str = "Article", link_kind: str = "", link_id: int = 0, u=Depends(user)):
    tpl = ("## When to use\n\n## Prerequisites\n\n## Steps\n- [ ] step one\n- [ ] step two\n\n## Verify\n\n## Rollback\n" if kind == "Runbook"
           else "## Symptoms\n\n## Cause\n\n## Resolution\n")
    return render(request, "kb_edit.html", u, a={"id": 0, "title": "", "kind": kind, "body": tpl, "tags": "", "status": "Published", "owner_group": ""}, link_kind=link_kind, link_id=link_id)

@router.post("/kb/from-ticket/{tid}")
def kb_from_ticket(tid: int, u=Depends(user)):
    t = q("SELECT * FROM tickets WHERE id=?", (tid,), one=True)
    if not t: raise HTTPException(404)
    notes = q("SELECT ts, author, note, kind FROM ticket_notes WHERE ticket_id=? ORDER BY id", (tid,))
    body = (f"## Symptoms\n{t['description'] or ''}\n\n## Resolution\n" + "\n".join(f"- {n['note']}" for n in notes if (n["kind"] or "") != "system") +
            f"\n\n## Source\nCaptured from #ticket-{tid}.\n")
    aid = ex("INSERT INTO kb_articles(title,kind,body,tags,status,owner_group,created,updated,who,source_ticket) VALUES(?,?,?,?,?,?,?,?,?,?)",
             (t["title"], "Article", body, (t["group_name"] or "").lower(), "Draft", t["group_name"], now(), now(), u["username"], tid))
    _version(aid, u["username"], f"drafted from ticket #{tid}")
    ex("INSERT OR IGNORE INTO kb_links(article_id,kind,oid,who,ts) VALUES(?,?,?,?,?)", (aid, "ticket", tid, u["username"], now()))
    audit(u, f"KB draft #{aid} from ticket #{tid}"); return go(f"/kb/a/{aid}/edit", "Draft created from the ticket — edit and publish")

@router.post("/kb/save")
def kb_save(u=Depends(user), id: int = Form(0), title: str = Form(...), kind: str = Form("Article"), body: str = Form(""), tags: str = Form(""), status: str = Form("Published"),
            owner_group: str = Form(""), note: str = Form(""), link_kind: str = Form(""), link_id: int = Form(0), org_id: str = Form("")):
    _migrate_cols()
    kind = kind if kind in ("Article", "Runbook") else "Article"; status = status if status in ("Draft", "Published", "Retired") else "Published"
    tags = ",".join(dict.fromkeys(t.strip().lower() for t in tags.split(",") if t.strip()))
    if id:
        a = q("SELECT * FROM kb_articles WHERE id=?", (id,), one=True)
        _require_article_write(u, a)
        if a["body"] == body and a["title"] == title and a["tags"] == tags and a["status"] == status and a["kind"] == kind and (a["owner_group"] or "") == owner_group:
            return go(f"/kb/a/{id}", "No changes")
        ex("UPDATE kb_articles SET title=?, kind=?, body=?, tags=?, status=?, owner_group=?, updated=?, who=? WHERE id=?", (title, kind, body, tags, status, owner_group, now(), u["username"], id))
    else:
        oid = ten.require_create_org(u, org_id) if not u.get("is_platform_admin") else (int(org_id) if str(org_id).isdigit() else None)
        if not u.get("is_platform_admin") and oid is None:
            raise HTTPException(400, "org_id is required")
        id = ex("INSERT INTO kb_articles(title,kind,body,tags,status,owner_group,created,updated,who,org_id) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (title, kind, body, tags, status, owner_group, now(), now(), u["username"], oid))
    _version(id, u["username"], note or ("created" if not q("SELECT 1 FROM kb_versions WHERE article_id=?", (id,)) else "edited"))
    if link_kind in KINDS and link_id:
        tb, _ = KINDS[link_kind]
        if not q(f"SELECT 1 FROM {tb} WHERE id=?", (link_id,)):
            return go(f"/kb/a/{id}", f"Linked {link_kind} #{link_id} not found / out of scope")
        ex("INSERT OR IGNORE INTO kb_links(article_id,kind,oid,who,ts) VALUES(?,?,?,?,?)", (id, link_kind, link_id, u["username"], now()))
    audit(u, f"KB #{id} saved ({status})"); return go(f"/kb/a/{id}", "Saved")

def _linked_objs(aid):
    out = []
    for l in q("SELECT * FROM kb_links WHERE article_id=? ORDER BY kind, oid", (aid,)):
        tb, col = KINDS.get(l["kind"], (None, None))
        o = q(f"SELECT {col} label FROM {tb} WHERE id=?", (l["oid"],), one=True) if tb else None
        out.append(dict(l, label=(o or {}).get("label") or "(deleted)", url=f"/{tb}/{l['oid']}"))
    return out

@router.get("/kb/a/{aid}", response_class=HTMLResponse)
def kb_view(request: Request, aid: int, ticket: int = 0, msg: str = "", u=Depends(user)):
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    ex("UPDATE kb_articles SET views=views+1 WHERE id=?", (aid,))
    runs = q("SELECT * FROM kb_runs WHERE article_id=? ORDER BY id DESC LIMIT 20", (aid,))
    return render(request, "kb_view.html", u, a=a, html=md(a["body"], step_boxes=a["kind"] == "Runbook"), links=_linked_objs(aid), runs=runs, ticket=ticket,
                  nver=q("SELECT COUNT(*) n FROM kb_versions WHERE article_id=?", (aid,), one=True)["n"], kinds=KINDS, related=suggest(a["title"] + " " + (a["tags"] or "").replace(",", " "), {aid}, 4), msg=msg)

@router.get("/kb/a/{aid}/edit", response_class=HTMLResponse)
def kb_edit(request: Request, aid: int, msg: str = "", u=Depends(user)):
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    return render(request, "kb_edit.html", u, a=a, link_kind="", link_id=0, msg=msg, orgs=_orgs_for(u))

@router.get("/kb/a/{aid}/history", response_class=HTMLResponse)
def kb_history(request: Request, aid: int, v: int = 0, u=Depends(user)):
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
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    _require_article_write(u, a)
    v = q("SELECT * FROM kb_versions WHERE id=? AND article_id=?", (vid, aid), one=True)
    if not v: raise HTTPException(404)
    ex("UPDATE kb_articles SET title=?, body=?, tags=?, updated=?, who=? WHERE id=?", (v["title"], v["body"], v["tags"], now(), u["username"], aid))
    _version(aid, u["username"], f"restored version #{vid}"); audit(u, f"KB #{aid} restored to version #{vid}"); return go(f"/kb/a/{aid}", f"Restored version #{vid}")

@router.post("/kb/link")
def kb_link(request: Request, u=Depends(user), article_id: int = Form(...), kind: str = Form(...), oid: int = Form(...), back: str = Form("")):
    if kind not in KINDS: raise HTTPException(400)
    a = q("SELECT * FROM kb_articles WHERE id=?", (article_id,), one=True)
    _require_article_write(u, a)
    tb, _ = KINDS[kind]
    if not q(f"SELECT 1 FROM {tb} WHERE id=?", (oid,)): return go(back or f"/kb/a/{article_id}", f"No such {kind} #{oid} (or out of scope)")
    ex("INSERT OR IGNORE INTO kb_links(article_id,kind,oid,who,ts) VALUES(?,?,?,?,?)", (article_id, kind, oid, u["username"], now()))
    if kind == "ticket":
        from ..main_p3 import _sysnote; _sysnote(oid, u["username"], f"linked KB article #{article_id}")
    audit(u, f"KB #{article_id} linked to {kind} #{oid}"); return go(back if back.startswith("/") else f"/kb/a/{article_id}", "Linked")

@router.post("/kb/unlink")
def kb_unlink(u=Depends(user), article_id: int = Form(...), kind: str = Form(...), oid: int = Form(...), back: str = Form("")):
    a = q("SELECT * FROM kb_articles WHERE id=?", (article_id,), one=True)
    _require_article_write(u, a)
    ex("DELETE FROM kb_links WHERE article_id=? AND kind=? AND oid=?", (article_id, kind, oid)); audit(u, f"KB #{article_id} unlinked from {kind} #{oid}")
    return go(back if back.startswith("/") else f"/kb/a/{article_id}", "Unlinked")

@router.post("/kb/a/{aid}/run")
async def kb_run(request: Request, aid: int, u=Depends(user)):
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
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    if not a: raise HTTPException(404)
    body = f"# {a['title']}\n\n{a['body'] or ''}\n"
    return PlainTextResponse(body, headers={"Content-Disposition": f'attachment; filename="kb-{aid}.md"'})

@router.post("/kb/a/{aid}/delete")
def kb_delete(aid: int, u=Depends(user)):
    a = q("SELECT * FROM kb_articles WHERE id=?", (aid,), one=True)
    _require_article_write(u, a)
    ex("DELETE FROM kb_runs WHERE article_id=?", (aid,))
    ex("DELETE FROM kb_links WHERE article_id=?", (aid,))
    ex("DELETE FROM kb_versions WHERE article_id=?", (aid,))
    ex("DELETE FROM kb_articles WHERE id=?", (aid,))
    audit(u, f"KB #{aid} deleted"); return go("/kb", "Article deleted")

JINJA = {"kb_panel": panel, "kb_md": md}

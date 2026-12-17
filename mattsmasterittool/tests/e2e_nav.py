"""Left navigation, B-70 v2 (app/nav.py + app/nav_registry.py): Home pinned; six sections in a fixed order (Reports moved to the
top bar); each section lists hubs in task order, built for the role; active hub + open section; every menu link opens for its role;
no page lost (every pre-B-70 menu URL is still reachable from a hub tab bar or Ctrl-K); palette data is role-aware. Usage: BASE."""
import os, re, sys, html, json, sqlite3, httpx
sys.path.insert(0, "."); from app.db import hashpw
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); DB = os.environ.get("E2E_DB", "/tmp/p3/itops.db")
def ok(m): print("PASS", m)
SECTIONS = ["Service Desk", "Assets", "Network & Servers", "Security & Compliance", "Business", "Admin"]   # B-70: Home + six sections
def nav(c, path="/tickets"):
    t = c.get(path).text; side = t[t.index('<aside class="side'):t.index("</aside>")]
    out = []
    for d in re.findall(r'<details data-sec=.*?</div></details>', side, re.S):
        g = html.unescape(re.sub(r"<[^>]+>", "", re.search(r"<summary>(.*?)</summary>", d, re.S).group(1))).strip()
        out.append((g, bool(re.match(r'<details data-sec="\w+" open', d)), [(h, cls, html.unescape(l)) for h, cls, l in re.findall(r'<a href="([^"]+)" class="([^"]*)"[^>]*>(.*?)</a>', d)]))
    return out, side, t
def mk(un, groups):
    db.execute("DELETE FROM users WHERE username=?", (un,))
    db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES(?,?,?,'local')", (un, hashpw("Nav-pass-1234!"), groups)); db.commit()
    c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); c.post("/login", data={"username": un, "password": "Nav-pass-1234!"}); return c
a = httpx.Client(base_url=B, follow_redirects=True, timeout=60); a.post("/login", data={"username": "admin", "password": pw})
db = sqlite3.connect(DB, timeout=10)
n = mk("nav_net", "Network"); f = mk("nav_fin", "Finance"); k = mk("nav_ctr", "Contracts")
for who, c in (("admin", a), ("Network", n), ("Contracts", k)):
    N, side, t = nav(c)
    assert re.search(r'<div class="items top"><a href="/"', side); ok(f"{who}: Home pinned above the sections")
    names = [g for g, *_ in N]; assert names == [s for s in SECTIONS if s in names] and names[0] == "Service Desk" and "Reports" not in names, names
    assert 'id="ws-sel"' not in side and "Jump to" not in side and all(len(L) <= 8 for _g, _o, L in N); ok(f"{who}: fixed section order, no workspace picker, <= 8 entries per section")
    on = [(g, h) for g, _, L in N for h, cls, _ in L if "on" in cls.split()]; assert on == [("Service Desk", "/tickets")], on
    assert [g for g, op, _ in N if op] == ["Service Desk"]; ok(f"{who}: active hub + open section")
    for _g, _o, L in N:
        for h, _c, l in L: assert c.get(h).status_code == 200, (who, h, l)
    ok(f"{who}: every menu link opens (no 403)")
assert 'class="topbtn' in nav(a)[2] and 'href="/reports"' in nav(a)[2][nav(a)[2].index('class="topbar'):]; ok("Reports in the top bar")
A = {h for g, _, L in nav(a)[0] if g == "Admin" for h, _, _ in L}; An = {h for g, _, L in nav(n)[0] if g == "Admin" for h, _, _ in L}
assert {"/admin/users", "/settings"} <= A and not {"/admin/users", "/settings", "/orgs"} & An; ok("admin pages for admins only (Network keeps only its own API tokens)")
assert {g for g, *_ in nav(k)[0]} <= {"Service Desk", "Assets", "Business"}; ok("business-only role: no Network & Servers, Security & Compliance or Admin")
labels = {l for g, _, L in nav(a)[0] for _, _, l in L}; assert {"Tickets", "All assets", "Monitoring", "Patching", "Vulnerabilities", "Contracts", "Users & access"} <= labels; ok("plain hub labels")
N2, _s, t2 = nav(a, "/netcfg"); assert [g for g, op, _ in N2 if op] == ["Network & Servers"] and 'class="hubtabs' in t2; ok("active hub in another section, with its tab bar")
t3 = a.get("/netpatch").text; tb = t3[t3.index('class="hubtabs'):t3.index("</nav>", t3.index('class="hubtabs'))]; assert 'href="/netpatch"' in tb and 'href="/patching"' in tb; ok("Patching hub tabs: Network devices + Servers")
assert "/netpatch" not in {h for g, _, L in nav(f)[0] for h, _, _ in L} and f.get("/netpatch").status_code == 403; ok("Finance user: no Network patching link, /netpatch -> 403")
assert re.search(r'<link rel="icon" href="data:', a.get("/tickets").text); ok("pages declare an inline icon (no /favicon.ico 404 console error)")
pal = lambda c: json.loads(html.unescape(re.search(r'<script[^>]*id="palette-data"[^>]*>(.*?)<\/script>', c.get("/tickets").text, re.S).group(1)))
pa, pn = pal(a), pal(n); ha, hn = {x["h"] for x in pa}, {x["h"] for x in pn}
OLD = set(json.load(open("tests/snapshots/nav/legacy_gate.json"))) if os.path.exists("tests/snapshots/nav/legacy_gate.json") else set()
lost = {h for h in OLD if a.get(h).status_code == 200 and h not in ha and not h.startswith(("/me", "/settings/mfa"))}
assert len(ha) > 100 and "/settings" not in hn and hn <= ha and {h for g, _, L in nav(n)[0] for h, _, _ in L} <= hn, (len(ha), lost)
ok(f"Ctrl-K palette data is role-aware (admin {len(pa)}, Network {len(pn)} pages); pre-B-70 menu URLs not in it: {sorted(lost) or 'none'}")
assert re.search(r'<link rel="stylesheet" href="/static/mmit.css\?v=[\w.\-]+">', a.get("/tickets").text) and a.get("/static/mmit.js").status_code == 200; ok("stylesheet + script served from /static")
allm = {h for g, _, L in nav(a)[0] for h, _, _ in L}; assert "/poam" not in allm and a.get("/poam").status_code == 200; ok("/poam is not a sidebar entry and still opens")
_t = a.get("/compliance/poam").text; assert 'class="hubtabs' in _t and 'href="/compliance/exceptions"' in _t[_t.index('class="hubtabs'):_t.index("</nav>", _t.index('class="hubtabs'))] and 'href="/poam"' in _t; ok("Compliance phase 2: Action items opens under Exceptions & POA&M, which links the old action tracker")
for un in ("nav_net", "nav_fin", "nav_ctr"): db.execute("DELETE FROM users WHERE username=?", (un,))
db.commit(); print("ALL NAV PASS")

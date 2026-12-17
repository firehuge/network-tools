"""B-70 nav guard (unit job: no server, no sign-in, seconds). Spec: compliance/specs/B-70-clean-ui-navigation.md section 9.2.

G1  every GET page route has a home (menu entry, hub tab, EXTRA row, a registered parent, or the hidden list with a reason)
G2  menu size: spec limits (<=7 top-level incl. Home, <=8 entries per section, <=8 tabs per hub, admin <=45, business role <=12)
G3  no internal build ids (B-nn, E-nn, RS-nnn) in labels, hub tabs, template text or visible strings
G4  every hub tab points at a real route; a hub has at least two tabs
G5  role menu snapshots (tests/snapshots/nav/<role>.json); refresh with --update-nav-snapshots and say why in the PR

Ratchet: today's violations are in tests/nav_guard_allow.json. A fixed item MUST be deleted from it (a stale entry fails), so it only
shrinks. Phase A (nav.py v1): spec limits that are not met yet print as XFAIL and the guard enforces "nothing may grow past the
baseline in tests/nav_guard_limits.json". Phase B starts by itself the day app/nav_registry.py exists (or NAV_GUARD_PHASE=B): the spec
limits become hard. A stripped public tree is detected by the missing docs/handoff (or NAV_GUARD_STRIP=1): allow-list entries for routes that are gone are only noted, G5 is not compared.
--update-nav-allow rewrites the allow-list, but only ever removes entries."""
import json, os, pathlib, sys, tempfile
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent))
import nav_guard_lib as G

fails, xfails = [], []
def ok(m): print("PASS", m)
def fail(gate, m): fails.append(f"{gate}: {m}"); print("FAIL", gate, m)
def xfail(gate, m): xfails.append(f"{gate}: {m}"); print("XFAIL", gate, m)

# ---- 0. the guard guards itself: synthetic input it must flag (or must not)
R = G.Registry(); R.add("/tickets", "Tickets", "Service Desk"); R.add("/kb", "Knowledge base", "Service Desk"); R.hubs["itsm"] = [("/tickets", "Tickets"), ("/kb", "Knowledge base")]
hid = G.hidden_matcher([{"path": "/api/", "match": "prefix", "kind": "api", "reason": "x"}, {"path": "/login", "match": "exact", "kind": "auth", "reason": "x"}])
assert G.find_orphans({"/tickets": 1, "/tickets/new": 1, "/api/x": 1, "/login": 1, "/new-page": 1, "/tickets/{id}": 1, "/lonely/{id}": 1}, R, hid) == (["/new-page"], ["/lonely/{id}"])
assert G.find_orphans({"/new-page": 1, "/new-page/{id}": 1}, R, hid, ["/new-page"]) == (["/new-page"], [])
R2 = G.Registry(); R2.add("/a", "Crypto (B-20)"); R2.add("/b", "Linked E-01 deals"); R2.add("/c", "Build R" + "S-184"); R2.add("/d", "SHA-256 and P-384 keys"); R2.hubs["h"] = [("/e", "Evidence B-64")]
assert [x.split(":")[0] for x in G.label_problems(R2)] == ["/a", "/b", "/c", "/e"], G.label_problems(R2)
menu9 = {"Global admin": {"top": ["Home"] + [f"S{i}" for i in range(8)], "sections": {"S": [("/x%d" % i, "x") for i in range(50)]}}, "BD": {"top": ["Home"], "sections": {"S": [("/x%d" % i, "x") for i in range(13)]}}}
SP = G.jload("nav_guard_limits.json")["spec"]
assert len(G.limit_report(menu9, {"big": 9, "one": 1}, SP)) == 7, G.limit_report(menu9, {"big": 9, "one": 1}, SP)
assert G.ratchet(["a", "b"], ["b", "c"], "x") == (["a"], ["c"])
with tempfile.TemporaryDirectory() as d:
    t = pathlib.Path(d) / "app" / "templates"; t.mkdir(parents=True); (pathlib.Path(d) / "app" / "m.py").write_text('"""doc B-99"""\nx = "visible E-07"\n')
    (t / "a.html").write_text("{# B-20 #}<!-- E-01 --><script>var s='B-64'<" + "/script><p>see B-65 here</p>\n")
    assert set(G.scan_visible_ids(d)) == {"app/templates/a.html::B-65", "app/m.py::E-07"}, G.scan_visible_ids(d)
ok("guard self-test: orphan, id, limit, ratchet and id-scan checks catch what they should and skip comments, docstrings and P-384")

# ---- inputs
allow = G.jload("nav_guard_allow.json"); hidden_entries = G.jload("nav_guard_hidden.json"); LIM = G.jload("nav_guard_limits.json")
routes = G.get_routes(); reg = G.registry(); hid = G.hidden_matcher(hidden_entries); phaseB = G.has_v2()
print(f"routes: {len(routes)} GET | registry pages: {len(reg.pages)} | hubs: {len(reg.hubs)} | phase {'B (nav registry present)' if phaseB else 'A (nav.py v1)'}{' | STRIP' if G.STRIP else ''}")
shrunk = {}

# ---- hidden list hygiene (spec 9.1: every non-page kind needs a reason)
bad = [e for e in hidden_entries if e.get("kind") not in G.KINDS or not str(e.get("reason", "")).strip() or e.get("match") not in ("exact", "prefix")]
assert not bad, bad
if not G.STRIP:
    dead = [e["path"] for e in hidden_entries if not any((p == e["path"]) if e["match"] == "exact" else p.startswith(e["path"]) for p in list(routes) + ["/static"])]
    if dead: fail("G1", f"hidden-list entries that match no route (delete them): {dead}")
ok(f"hidden list: {len(hidden_entries)} entries, each with a kind and a reason")

# ---- G1 orphans
pages, _ = G.find_orphans(routes, reg, hid)
_, details = G.find_orphans(routes, reg, hid, set(pages) | set(allow["orphans"]))
new, stale = G.ratchet(pages, allow["orphans"], "orphans")
gone = [p for p in stale if p not in routes]; stale = [p for p in stale if p in routes]    # route removed (module absent in a stripped tree, or page deleted): not a failure, just tidy up
if gone: print("NOTE G1 allow-list orphans whose route no longer exists (delete when convenient):", gone)
if new: fail("G1", f"{len(new)} page route(s) with no home. Give each a registry row / hub tab, or add it to tests/nav_guard_hidden.json with a reason: {new}")
if stale: fail("G1", f"fixed or removed, delete from nav_guard_allow.json orphans: {stale}")
shrunk["orphans"] = [p for p in allow["orphans"] if p not in stale]
dnew, dstale = G.ratchet(details, allow["detail_orphans"], "detail")
dstale = [p for p in dstale if p in routes]
if dnew: fail("G1", f"{len(dnew)} parameter route(s) whose parent is not in the menu: {dnew}")
if dstale: fail("G1", f"delete from nav_guard_allow.json detail_orphans: {dstale}")
shrunk["detail_orphans"] = [p for p in allow["detail_orphans"] if p not in dstale]
if not (new or stale or dnew or dstale): ok(f"G1: every page route has a home ({len(allow['orphans'])} orphans + {len(allow['detail_orphans'])} details are allow-listed, expected until B-70 items 8, 10 and 11 land)")
if allow["orphans"]: xfail("G1", f"{len(allow['orphans'])} orphan pages still allow-listed (spec target: 0)")

# ---- G3 internal ids
lp = G.label_problems(reg)
if lp: fail("G3", f"internal build ids in menu or tab labels: {lp}")
ids = G.scan_visible_ids()
inew, istale = G.ratchet(ids, allow["visible_ids"], "ids")
istale = [k for k in istale if (G.ROOT / k.split("::")[0]).exists()]
if inew: fail("G3", "internal build ids (B-nn, E-nn, RS-nnn) in visible text, remove the id: " + ", ".join(f"{k} (line {ids[k]})" for k in inew))
if istale: fail("G3", f"fixed, delete from nav_guard_allow.json visible_ids: {istale}")
shrunk["visible_ids"] = [k for k in allow["visible_ids"] if k not in istale]
if not lp and not inew and not istale: ok(f"G3: no internal ids in labels; {len(allow['visible_ids'])} ids in page text allow-listed")
if allow["visible_ids"]: xfail("G3", f"{len(allow['visible_ids'])} internal ids still visible in page text (spec target: 0, B-70 item 4)")

# ---- G4 tabs
for hub, tabs in reg.hubs.items():
    dead = [h for h, _l in tabs if h not in routes]
    if dead: fail("G4", f"hub '{hub}' has tab(s) that are not routes: {dead}")
    if len(tabs) < 2: fail("G4", f"hub '{hub}' has {len(tabs)} tab (one tab = a plain menu entry)")
gone = sorted(h for h, d in reg.pages.items() if d["kind"] == "page" and h not in routes and h != "/" and not hid(h))
if gone and G.STRIP and not phaseB:    # stripped public tree before the module-aware registry: rows of absent modules are a known, ratcheted gap (spec G7)
    gnew, gstale = G.ratchet(gone, allow.get("strip_dead_rows", []), "strip")
    if gnew: fail("G4", f"menu rows whose page is not in this stripped tree (module-aware registry rows fix this): {gnew}")
    else: xfail("G4", f"{len(gone)} menu row(s) of an absent module still show in the stripped tree (B-70 item 8 makes rows module-aware): {gone}")
    gone = []
elif gone: fail("G4", f"menu or EXTRA rows that are not routes (a renamed or removed page): {gone}")
if not [f for f in fails if f.startswith("G4")]: ok(f"G4: {len(reg.hubs)} hubs, every tab and menu row is a real route, none has fewer than two tabs")

if G.STRIP:
    _sd = [h for h in allow.get("strip_dead_rows", []) if h in routes]
    if _sd: fail("G4", f"strip_dead_rows entries whose page exists in this tree, delete them: {_sd}")
# ---- G2 limits
menus = {r: G.role_menu(u) for r, u in G.ROLES.items()}
tabs_per_hub = {h: len(t) for h, t in reg.hubs.items()}
spec_breaches = G.limit_report(menus, tabs_per_hub, SP)
if phaseB:
    if spec_breaches: fail("G2", f"{len(spec_breaches)} spec limit breach(es): {spec_breaches}")
    else: ok("G2 (phase B, hard): every role is inside the spec limits")
else:
    base = LIM["baseline"]; grown = []
    for r, m in menus.items():
        if len(m["top"]) > base["role_top"].get(r, 99): grown.append(f"{r}: {len(m['top'])} top-level entries (baseline {base['role_top'].get(r)})")
        n = sum(len(v) for v in m["sections"].values())
        if n > base["role_entries"].get(r, 999): grown.append(f"{r}: {n} menu entries (baseline {base['role_entries'].get(r)})")
    if max(tabs_per_hub.values()) > base["max_tabs_per_hub"]: grown.append(f"a hub has {max(tabs_per_hub.values())} tabs (baseline {base['max_tabs_per_hub']})")
    if grown: fail("G2", "menu grew past today's baseline (B-70 shrinks it, it must not grow): " + "; ".join(grown))
    else: ok("G2 (phase A): no role's menu is larger than the B-70 baseline")
    if spec_breaches:
        xfail("G2", f"{len(spec_breaches)} spec-limit breaches until nav.py v2 lands; e.g. " + "; ".join(spec_breaches[:4]) + " ...")
    else: print("XPASS G2 spec limits are already met; delete the phase A branch (NAV_GUARD_PHASE=B)")

# ---- G5 snapshots
from app import db as _db
_missing = sorted(set(_db.GROUPS) - {g for u in G.ROLES.values() for g in u["group_list"]})
if _missing: fail("G5", f"role(s) {_missing} in app.db.GROUPS have no snapshot user: add them to ROLES in tests/nav_guard_lib.py")
SNAP = HERE / "snapshots" / "nav"
def snap(role, m): return json.dumps({"role": role, "top": m["top"], "sections": {s: [list(x) for x in v] for s, v in m["sections"].items()}}, indent=1, sort_keys=False) + "\n"
fn = lambda role: SNAP / (role.lower().replace(" + ", "-plus-").replace(" ", "-") + ".json")
if "--update-nav-snapshots" in sys.argv:
    SNAP.mkdir(parents=True, exist_ok=True)
    for r, m in menus.items(): fn(r).write_text(snap(r, m))
    ok(f"G5: wrote {len(menus)} snapshots (say why in the PR description)")
elif G.STRIP: print("SKIP G5 (stripped tree: module-dependent menus are not compared)")
else:
    diff = [r for r, m in menus.items() if not fn(r).exists() or fn(r).read_text() != snap(r, m)]
    if diff: fail("G5", f"role menu changed without review for {diff}. If intended run: python tests/test_nav_guard.py --update-nav-snapshots, and say why in the PR description")
    else: ok(f"G5: {len(menus)} role menus match tests/snapshots/nav/")

if "--update-nav-allow" in sys.argv:
    (HERE / "nav_guard_allow.json").write_text(json.dumps(dict(allow, **shrunk), indent=1) + "\n"); print("allow-list rewritten (entries removed only)")
    sys.exit(0)
print(f"XFAIL summary: {len(xfails)} expected-fail gate(s) (shrink these, do not add)")
if fails: print("NAV GUARD FAIL: " + " | ".join(f[:160] for f in fails)); sys.exit(1)
print("ALL NAV GUARD PASS")

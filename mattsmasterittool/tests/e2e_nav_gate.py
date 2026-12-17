"""B-70 screenshot gate (spec item 17): sign in as each role against the ISOLATED e2e server (never live /opt/mmit/data),
read the sidebar, open every top-level hub, screenshot it at 1280x800 and fail when the menu is empty, a menu link answers 403 (or any
error) or a hub opens a 403 page. Roles: a global admin, a business-only role (default Contracts) and a read-only IT role (default Auditor);
E2E_GATE_ROLES=Role1,Role2 adds more. Screenshots: $E2E_GATE_DIR (default /workspace/handoff/ux/gate, else tests/out/gate), one folder per role.
Menu-size limits come from tests/nav_guard_limits.json: hard once app/nav_registry.py exists, XFAIL lines before.
Usage: MMIT_PWFILE=... python tests/e2e_nav_gate.py BASE   (E2E_PLAYWRIGHT_SITE=<playwright site-packages> if it is not installed)"""
import json, os, pathlib, re, sqlite3, sys
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from tests.e2e_skip import skip
if os.environ.get("E2E_PLAYWRIGHT_SITE"): sys.path.append(os.environ["E2E_PLAYWRIGHT_SITE"])
try: from playwright.sync_api import sync_playwright
except Exception: skip("playwright not installed (pip install playwright)")
from app.db import hashpw
ROOT = pathlib.Path(__file__).resolve().parent.parent
B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8811").rstrip("/")
DB = os.environ.get("E2E_DB") or os.environ["ITOPS_DB"]
assert "/opt/mmit/data" not in os.path.realpath(DB), "refusing to use live data"
pw_admin = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
OUT = pathlib.Path(os.environ.get("E2E_GATE_DIR") or ("/workspace/handoff/ux/gate" if pathlib.Path("/workspace/handoff/ux").is_dir() else ROOT / "tests" / "out" / "gate"))
SPEC = json.loads((ROOT / "tests" / "nav_guard_limits.json").read_text())["spec"]
PHASE_B = (ROOT / "app" / "nav_registry.py").exists() or os.environ.get("NAV_GUARD_PHASE") == "B"
extra = [r.strip() for r in os.environ.get("E2E_GATE_ROLES", "").split(",") if r.strip()]
ROLES = [("admin", None, "Admin"), ("business-contracts", "Contracts", None), ("readonly-auditor", "Auditor", None)] + [(r.lower().replace(" ", "-"), r, None) for r in extra]
ok = lambda m: print("PASS", m); fails = []
def bad(m): fails.append(m); print("FAIL", m)

SIDEBAR_JS = """() => { const side = document.querySelector('aside.side'); if (!side) return null;
  const secs = [...side.querySelectorAll('details[data-sec]')].map(d => ({name: d.querySelector('summary').textContent.trim(),
    links: [...d.querySelectorAll('a[href]')].map(a => a.getAttribute('href'))}));
  return {home: !!side.querySelector('a[href="/"]'), secs}; }"""
def is_403(status, body): return status == 403 or "Error 403." in body or "This page is for these roles" in body

db = sqlite3.connect(DB, timeout=10)
def mkuser(u, group):
    db.execute("DELETE FROM users WHERE username=?", (u,))
    db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES(?,?,?,'local')", (u, hashpw("Gate-pass-1234!"), group)); db.commit()
made = []
with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    # sanity: the 403 detector really fires on a page this role may not open
    for label, group, _ in ROLES:
        user, pw = ("admin", pw_admin) if group is None else ("gate_" + label.replace("-", "_"), "Gate-pass-1234!")
        if group is not None: mkuser(user, group); made.append(user)
        ctx = br.new_context(base_url=B, viewport={"width": 1280, "height": 800}); page = ctx.new_page(); page.set_default_timeout(20000)
        page.goto("/login"); page.fill("input[name=username]", user); page.fill("input[name=password]", pw); page.click("form[action='/login'] button.btn"); page.wait_for_load_state("networkidle")
        if "/login" in page.url: bad(f"{label}: sign-in failed"); ctx.close(); continue
        page.goto("/"); page.wait_for_load_state("networkidle")
        side = page.evaluate(SIDEBAR_JS)
        d = OUT / label; d.mkdir(parents=True, exist_ok=True)
        if not side or not side["secs"] or not any(s["links"] for s in side["secs"]):
            bad(f"{label}: the menu is empty"); page.screenshot(path=str(d / "00-home-EMPTY-MENU.png")); ctx.close(); continue
        page.screenshot(path=str(d / "00-home.png"))
        for s in side["secs"]:
            if not s["links"]: bad(f"{label}: menu section '{s['name']}' has no links")
        top = 1 + len(side["secs"]); n_links = len({h for s in side["secs"] for h in s["links"]})
        over = top > SPEC["top_level_max"] or (label.startswith("business") and n_links > SPEC["business_sidebar_max"]) or (group is None and n_links > SPEC["admin_sidebar_max"])
        if over and PHASE_B: bad(f"{label}: {top} top-level entries, {n_links} links is over the spec limits")
        elif over: print(f"XFAIL {label}: {top} top-level entries and {n_links} links; spec allows {SPEC['top_level_max']} / admin {SPEC['admin_sidebar_max']} / business {SPEC['business_sidebar_max']} (until nav v2 lands)")
        else: ok(f"{label}: {top} top-level entries, {n_links} links, inside the limits")
        # every menu link must open for this role (same session cookies)
        dead = []
        for h in sorted({h for s in side["secs"] for h in s["links"]}):
            r = ctx.request.get(h, max_redirects=5); body = r.text() if "text/html" in (r.headers.get("content-type") or "") else ""
            if is_403(r.status, body) or r.status >= 400: dead.append((h, r.status))
        if dead: bad(f"{label}: {len(dead)} menu link(s) fail for this role (403 or error): {dead[:8]}")
        else: ok(f"{label}: all {n_links} menu links open (no 403, no error)")
        # one screenshot per top-level hub: its first page
        for i, s in enumerate(side["secs"], 1):
            if not s["links"]: continue
            resp = page.goto(s["links"][0]); page.wait_for_load_state("networkidle")
            if is_403(resp.status, page.content()): bad(f"{label}: hub '{s['name']}' opens a 403 page ({s['links'][0]})")
            page.screenshot(path=str(d / f"{i:02d}-{re.sub(r'[^a-z0-9]+', '-', s['name'].lower()).strip('-')}.png"))
        ok(f"{label}: {len(side['secs'])} hub screenshots in {d}")
        if group is not None:    # the detector is trusted only if it flags a real 403 (a global-admin page for a non-admin)
            r = ctx.request.get("/settings"); assert is_403(r.status, r.text()), ("403 detector did not fire", r.status)
        ctx.close()
    br.close()
for u in made: db.execute("DELETE FROM users WHERE username=?", (u,))
db.commit()
if fails: print("NAV GATE FAIL:", len(fails), "problem(s)"); sys.exit(1)
print("ALL NAV GATE PASS")

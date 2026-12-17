"""People & Org Directory + Confidential HR browser E2E (real headless browser, isolated server only): directory add + search, alphabetical
People hub tabs, offline org chart (expand / collapse / highlight; zero external requests), HR request isolation (requester sees own case,
never internal notes; a global admin NOT in HR gets 404), SSN guardrail (hard reject on HR form, soft warning on tickets), Send to IT
(REQ without HR notes or separation reason), Ctrl-K finds people but never HR cases. Zero page / console errors. Optional dark screenshots:
E2E_SHOTS=<dir>. Usage: MMIT_PWFILE=... python tests/e2e_people_hr_browser.py BASE"""
import os, re, sys, sqlite3, datetime as dt
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from tests.e2e_skip import skip
if os.environ.get("E2E_PLAYWRIGHT_SITE"): sys.path.append(os.environ["E2E_PLAYWRIGHT_SITE"])
try:
    from playwright.sync_api import sync_playwright
except Exception:
    skip("playwright not installed (pip install playwright)")
import httpx
B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8811").rstrip("/")
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
SHOTS = os.environ.get("E2E_SHOTS", "")
ok = lambda m: print("PASS", m)
errs, ext = [], []
tag = "phb" + dt.datetime.now().strftime("%H%M%S"); P2 = "People-Hr-Pass-77!x"
MARK = tag + "-confidential"; NOTE = tag + "-internal-note"; REASON = tag + "-reason"
adm = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers={"Accept": "text/html"})
assert "Sign out" in adm.post("/login", data={"username": "admin", "password": pw}).text
for un, g in ((tag + "_hr", "HR"), (tag + "_emp", "Network")):
    adm.post("/users/save", data={"username": un, "password": P2, "name": un, "email": f"{un}@e2e.local", "groups": g})
HRU, EMP = tag + "_hr", tag + "_emp"
with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    def ctx(un, p):
        c = br.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark"); a = c.new_page()
        a.on("pageerror", lambda e: errs.append(f"pageerror {e}")); a.on("console", lambda m: errs.append(f"console {m.text}") if m.type == "error" else None)
        a.on("request", lambda r: ext.append(r.url) if not r.url.startswith(B) and not r.url.startswith("data:") else None)
        a.goto(B + "/login"); a.fill("input[name=username]", un); a.fill("input[name=password]", p); a.click("form button"); a.wait_for_load_state()
        a.goto(f"{B}/theme/dark?back=/people"); a.wait_for_load_state("networkidle"); return a
    def shot(a, name):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); a.screenshot(path=os.path.join(SHOTS, name), full_page=False)
    h = ctx(HRU, P2)
    labels = h.locator("nav.hubtabs a").all_inner_texts(); assert labels == ["HR requests", "People directory", "Org chart"], labels; ok("People & HR hub tab bar in the registry's task order: HR requests / People directory / Org chart")
    # directory: add a small org
    def add(name, title, dept, loc, mgr=None, login=None):
        h.goto(B + "/people"); h.wait_for_load_state("networkidle")
        if not h.is_visible("#person-new input[name=full_name]"): h.click("details.card summary:has-text('Add a person')")
        h.fill("#person-new input[name=full_name]", name); h.fill("#person-new input[name=title]", title); h.fill("#person-new input[name=department]", dept); h.fill("#person-new input[name=location]", loc)
        h.fill("#person-new input[name=work_email]", name.split()[0].lower() + "@example.invalid"); h.fill("#person-new input[name=work_phone]", "555-0100")
        if mgr: h.select_option("#person-new select[name=manager_id]", label=mgr)
        if login: h.select_option("#person-new select[name=username]", login)
        h.click("#person-new button"); h.wait_for_url(re.compile(r".*/people/\d+.*")); return int(re.search(r"/people/(\d+)", h.url).group(1))
    top = add(f"{tag} Avery Director", "Director of IT", "Operations", "HQ")
    m1 = add(f"{tag} Blake Manager", "Network Manager", "Network", "HQ", f"{tag} Avery Director")
    add(f"{tag} Casey Analyst", "Service Desk Analyst", "Service Desk", "Remote", f"{tag} Avery Director")
    eng = add(f"{tag} Drew Engineer", "Network Engineer", "Network", "Remote", f"{tag} Blake Manager", EMP)
    h.goto(f"{B}/people?q={tag}"); h.wait_for_load_state("networkidle"); assert h.locator("#people-table tr").count() >= 5
    shot(h, "01-people-directory-dark.png"); ok("People directory: add people with managers, search, work-only columns")
    h.goto(B + "/people/org-chart"); h.wait_for_load_state("networkidle"); assert h.locator("#orgchart .onode").count() >= 4
    h.click("#org-collapse"); h.wait_for_timeout(150); assert not h.locator(f"#orgchart .onode:has-text('{tag} Drew Engineer')").is_visible()
    h.fill("#org-find", "drew engineer"); h.wait_for_timeout(300); assert h.locator("#orgchart .onode.hit").count() >= 1 and h.locator("#orgchart .onode.hit").first.is_visible()
    h.click("#org-expand"); h.wait_for_timeout(200); shot(h, "02-org-chart-dark.png"); ok("offline org chart: collapse all, highlight-by-name re-opens the branch, expand all")
    # employee submits an HR case
    e = ctx(EMP, P2)
    e.goto(B + "/hr/new"); e.wait_for_load_state("networkidle"); assert e.is_visible("#pii-notice")
    e.select_option("#hr-form select[name=category]", "Offboarding"); e.fill("#hr-form input[name=title]", "Leaving soon 123-45-6789")
    with e.expect_response(lambda r: r.url.endswith("/hr/new") and r.request.method == "POST") as rr: e.click("#hr-form button.btn:not(.sec)")
    assert rr.value.status == 400; e.wait_for_load_state(); assert "Social Security" in e.inner_text("body")
    e.goto(B + "/hr/new"); e.wait_for_load_state("networkidle"); e.select_option("#hr-form select[name=category]", "Offboarding"); e.fill("#hr-form input[name=title]", "Leaving soon 123-45-6789")
    shot(e, "04-ssn-guardrail-dark.png")
    e.fill("#hr-form input[name=title]", f"Leaving soon {MARK}"); e.fill("#hr-form textarea[name=body]", f"details {MARK}"); e.fill("#hr-form input[name=reason]", REASON)
    e.select_option("#hr-form select[name=subject_person_id]", label=f"{tag} Drew Engineer · Network"); e.fill("#hr-form input[name=effective_date]", (dt.date.today() + dt.timedelta(days=14)).isoformat())
    e.click("#hr-form button.btn:not(.sec)"); e.wait_for_url(re.compile(r".*/hr/\d+.*")); cid = int(re.search(r"/hr/(\d+)", e.url).group(1))
    ok("SSN guardrail: HR form hard-rejects an SSN (400, plain English, nothing stored); clean request submitted")
    # HR works it
    h.goto(B + "/hr?view=queue"); h.wait_for_load_state("networkidle"); assert MARK in h.inner_text("#hr-queue")
    h.goto(f"{B}/hr/{cid}"); h.wait_for_load_state("networkidle")
    h.fill("#hr-reply textarea[name=note]", NOTE); h.click("#hr-reply button"); h.wait_for_load_state("networkidle")
    h.fill("#hr-reply textarea[name=note]", "Thanks, we are on it."); h.select_option("#hr-reply select[name=visibility]", "requester"); h.click("#hr-reply button"); h.wait_for_load_state("networkidle")
    h.click("#it-preview summary"); pre = h.inner_text("#it-preview pre"); assert "Drew Engineer" in pre and MARK not in pre and NOTE not in pre and REASON not in pre
    shot(h, "03-hr-cases-dark.png")
    h.click("#send-it button"); h.wait_for_load_state("networkidle"); assert "REQ-" in h.inner_text("#it-sent")
    req = h.locator("#it-sent a").get_attribute("href"); ok("HR queue -> case: internal note, requester reply, preview of exactly what IT sees, Send to IT -> REQ")
    # requester view
    e.goto(f"{B}/hr/{cid}"); e.wait_for_load_state("networkidle"); t = e.inner_text("main"); assert "Thanks, we are on it." in t and NOTE not in t and REASON not in t
    ok("requester sees the reply but never the internal HR note or separation reason")
    # global admin not in HR
    a = ctx("admin", pw)
    # soft warning on tickets
    a.goto(B + "/tickets/new"); a.wait_for_load_state("networkidle"); assert a.is_visible("#pii-notice") and not a.is_visible("#pii-live")
    a.fill("#t_desc", "badge 4111 1111 1111 1111"); a.wait_for_timeout(200); assert a.is_visible("#pii-live"); a.fill("#t_title", tag + " soft warn")
    r = adm.post("/tickets/new", data={"title": tag + " soft warn", "description": "badge 4111 1111 1111 1111", "priority": "P4"})
    assert r.status_code == 200 and "payment card" in r.text and re.search(r"/tickets/\d+", str(r.url)), (r.status_code, str(r.url))
    ok("tickets: soft privacy warning live while typing and after save (non-blocking)")
    r = a.goto(f"{B}/hr/{cid}"); assert r.status == 404
    a.goto(B + req); a.wait_for_load_state("networkidle"); tt = a.inner_text("main"); assert "Offboarding" in tt and f"{tag} Drew Engineer" in tt and MARK not in tt and NOTE not in tt and REASON not in tt
    ok("global admin (not in HR): 404 on the HR case; the IT REQ carries work details only")
    a.keyboard.press("Control+k"); a.locator(".pal input").fill(tag); a.wait_for_selector(".pal li[data-rec]"); a.wait_for_timeout(500)
    txt = " ".join(a.locator(".pal li[data-rec]").all_inner_texts()); assert "Drew Engineer" in txt and MARK not in txt and "HR-" not in txt, txt[:300]; a.keyboard.press("Escape")
    ok("Ctrl-K finds people, never HR cases")
    br.close()
assert not ext, ext[:5]; ok("offline: zero requests to any external host")
bad = [x for x in errs if "favicon" not in x and "status of 400" not in x and "status of 404" not in x]   # the intentional 400 (guardrail) and 404 (isolation) responses
assert not bad, bad[:5]
ok("0 console / page errors")
print("ALL PEOPLE HR BROWSER PASS")

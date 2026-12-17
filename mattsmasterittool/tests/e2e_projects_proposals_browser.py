"""Projects & Proposals browser E2E (real headless browser, isolated server only): create a Firewall Refresh project from a template
(preview -> create), interactive offline Gantt (critical path, arrows), Kanban drag-and-drop status move, RAID add, proposals pipeline, Won ->
Launch Transition wizard (preview -> launch -> transition project), Ctrl-K. Zero page / console errors. Optional dark screenshots: E2E_SHOTS=<dir>.
Usage: MMIT_PWFILE=... python tests/e2e_projects_proposals_browser.py BASE"""
import os, re, sys, sqlite3, datetime as dt
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from tests.e2e_skip import skip
if os.environ.get("E2E_PLAYWRIGHT_SITE"): sys.path.append(os.environ["E2E_PLAYWRIGHT_SITE"])
try:
    from playwright.sync_api import sync_playwright
except Exception:
    skip("playwright not installed (pip install playwright)")
B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8811").rstrip("/")
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
SHOTS = os.environ.get("E2E_SHOTS", "")
ok = lambda m: print("PASS", m)
errs = []
tag = "ppb" + dt.datetime.now().strftime("%H%M%S")
with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    c = br.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark"); a = c.new_page()
    a.on("pageerror", lambda e: errs.append(f"pageerror {e}")); a.on("console", lambda m: errs.append(f"console {m.text}") if m.type == "error" else None)
    a.goto(B + "/login"); a.fill("input[name=username]", "admin"); a.fill("input[name=password]", pw); a.click("form button"); a.wait_for_load_state()
    a.goto(f"{B}/theme/dark?back=/projects"); a.wait_for_load_state("networkidle")
    def shot(name):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); a.screenshot(path=os.path.join(SHOTS, name), full_page=False)
    # B-70: tabs follow the registry's task order; the proposal pipeline moved to its own Business > Opportunities hub
    labels = a.locator("nav.hubtabs a").all_inner_texts(); assert labels == ["Projects", "Templates"], labels
    assert a.locator("aside.side details[data-sec=biz] a[href='/proposals']").inner_text() == "Opportunities"; ok("Projects hub tabs Projects / Templates; the pipeline is the Business > Opportunities entry")
    # template -> project
    a.goto(B + "/projects/templates"); a.wait_for_load_state("networkidle")
    names = [x.strip() for x in a.locator("#tpl-list tr td:first-child b").all_inner_texts()]; assert names == sorted(names, key=str.lower) and len(names) == 5, names
    a.select_option("#tpl-form select[name=template]", "Firewall Refresh"); a.fill("#tpl-form input[name=name]", tag + " firewall refresh"); a.click("#tpl-form button"); a.wait_for_load_state("networkidle")
    assert a.locator("#tpl-preview tr").count() > 20; a.click("#tpl-create"); a.wait_for_url(re.compile(r".*/projects/\d+.*")); pid = int(re.search(r"/projects/(\d+)", a.url).group(1))
    ok("Create Project from Template: alphabetical catalog, preview plan, create Firewall Refresh project")
    a.goto(f"{B}/projects/{pid}?tab=gantt"); a.wait_for_selector("#gantt[data-ready='1']")
    assert a.locator("#gantt svg .g-bar").count() > 20 and a.locator("#gantt svg .g-bar.crit").count() > 5 and a.locator("#gantt svg .g-arr").count() > 10
    a.locator("#gzoom a[data-z=week]").click()
    a.wait_for_timeout(300); shot("01-projects-gantt-dark.png"); ok("offline SVG Gantt: bars, critical path, dependency arrows, zoom")
    # RAID + Kanban
    a.goto(f"{B}/projects/{pid}?tab=raid"); a.wait_for_load_state("networkidle")
    a.select_option("#raid-add select[name=kind]", "Risk"); a.fill("#raid-add input[name=title]", "Vendor ship date slips"); 
    with a.expect_response(lambda r: r.url.endswith("/raid") and r.request.method == "POST") as rr: a.click("#raid-add button")
    assert rr.value.status in (200, 302, 303), (rr.value.status, rr.value.text()[:300], rr.value.request.post_data)
    a.wait_for_load_state("networkidle")
    assert "Vendor ship date slips" in a.inner_text("#raid"); ok("RAID log: add a risk")
    a.goto(f"{B}/projects/{pid}?tab=board"); a.wait_for_load_state("networkidle")
    card = a.locator(".kcol[data-status='To Do'] .kcard").first; cid = card.get_attribute("data-id")
    with a.expect_response(lambda r: "/status" in r.url and r.request.method == "POST") as resp: card.drag_to(a.locator(".kcol[data-status='In Progress']"))
    assert resp.value.ok; a.reload(); a.wait_for_load_state("networkidle")
    assert a.locator(f".kcol[data-status='In Progress'] .kcard[data-id='{cid}']").count() == 1; shot("02-projects-kanban-raid-dark.png"); ok("Kanban drag-and-drop moves a task to In Progress (persisted, CSRF-protected)")
    # proposals
    a.goto(B + "/proposals"); a.wait_for_load_state("networkidle")
    if not a.is_visible("#opp-new input[name=name]"): a.click("details.card summary:has-text('New opportunity')")
    a.fill("#opp-new input[name=name]", tag + " network operations"); a.fill("#opp-new input[name=customer_name]", tag + " Agency"); a.fill("#opp-new input[name=est_value]", "750000")
    a.fill("#opp-new input[name=due_ts]", (dt.date.today() + dt.timedelta(days=12)).isoformat()); a.click("#opp-new button"); a.wait_for_url(re.compile(r".*/proposals/\d+.*")); oid = int(re.search(r"/proposals/(\d+)", a.url).group(1))
    a.goto(B + "/proposals"); a.wait_for_load_state("networkidle"); assert tag + " network operations" in a.inner_text("#pipeline") and a.locator("abbr.tip").count() >= 5
    shot("03-proposals-pipeline-dark.png"); ok("proposals: create opportunity, pipeline board with weighted value, glossary tooltips")
    st = a.evaluate(f"fetch('/proposals/{oid}/stage', {{method: 'POST', headers: {{Accept: 'application/json'}}, body: new URLSearchParams({{stage: 'Won', reason: 'Technical fit'}})}}).then(r => r.status)")
    assert st in (200, 303), st
    a.goto(f"{B}/proposals/{oid}/won"); a.wait_for_load_state("networkidle"); assert a.locator("#won-preview .card").count() >= 4 and a.locator("#won-launch").count() == 1
    shot("04-won-transition-wizard-dark.png")
    a.click("#won-launch button"); a.wait_for_url(re.compile(r".*/projects/\d+.*")); assert "Transition" in a.inner_text("main") or "transition" in a.inner_text("main")
    ok("Won -> Launch Transition wizard: preview, launch, lands on the new transition project")
    a.keyboard.press("Control+k"); a.locator(".pal input").fill(tag); a.wait_for_selector(".pal li[data-rec]"); a.wait_for_timeout(400)
    txt = " ".join(a.locator(".pal li[data-rec]").all_inner_texts()); assert "firewall refresh" in txt and "network operations" in txt, txt[:300]; a.keyboard.press("Escape")
    ok("Ctrl-K finds the project and the proposal")
    br.close()
bad = [e for e in errs if "favicon" not in e]
assert not bad, bad[:5]
ok("0 console / page errors")
print("ALL PROJECTS PROPOSALS BROWSER PASS")

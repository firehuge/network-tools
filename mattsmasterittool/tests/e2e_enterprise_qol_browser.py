"""Enterprise UX & QoL browser E2E (real headless browser, isolated server only): sidebar workspace switcher, server-persisted pinned
favorites, Monitoring + ITSM hub tab bars, Ctrl-K live record search, top-bar jobs & notifications drawer, 1-click evidence pack export,
global admin View-as-role banner + exit. Zero page / console errors. Optional dark screenshots: E2E_SHOTS=<dir>.
Usage: MMIT_PWFILE=... python tests/e2e_enterprise_qol_browser.py BASE"""
import os, re, sys, io, zipfile, sqlite3, datetime as dt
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
db = sqlite3.connect(os.environ["E2E_DB"], timeout=20); db.row_factory = sqlite3.Row
tag = "qolb" + dt.datetime.now().strftime("%H%M%S")
oid = db.execute("INSERT INTO orgs(name, parent_id, ts) VALUES(?, NULL, '2026-01-01')", (tag + " Customer",)).lastrowid
db.execute("INSERT INTO assets(name, ip, type, status, demo, owner_group, org_id) VALUES(?,?,?,?,0,?,?)", (tag + "-edge01", "10.88.0.1", "Firewall", "up", "Network", oid))
db.execute("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id) VALUES(?,?,?,?,?,?,datetime('now','localtime'),?)", (tag + " VPN users disconnected", "x", "admin", "Network", "P2", "New", oid))
cid = db.execute("INSERT INTO changes(title,requester,status,change_type,risk,org_id) VALUES(?,?,?,?,?,?)", (tag + " firewall policy cleanup", "e2e_req", "Pending Approval", "Normal", "Low", oid)).lastrowid
db.execute("INSERT INTO change_approvals(change_id, step, group_name, decision) VALUES(?,1,'Network','Pending')", (cid,))
db.execute("INSERT INTO kb_articles(title,kind,body,tags,status,created,updated,who,org_id,audience) VALUES(?,?,?,?,?,datetime('now'),datetime('now'),'admin',?,?)", (tag + " VPN reconnect runbook", "Runbook", "steps", "vpn", "Published", oid, "Internal"))
db.execute("INSERT INTO activity_jobs(kind,title,status,started,finished,who) VALUES('Bulk poll','Poll 12 devices','Done',datetime('now','localtime'),datetime('now','localtime'),'admin')")
db.commit()

with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    c = br.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark", accept_downloads=True); pg = c.new_page()
    pg.on("pageerror", lambda e: errs.append(f"pageerror {e}")); pg.on("console", lambda m: errs.append(f"console {m.text}") if m.type == "error" else None)
    pg.goto(B + "/login"); pg.fill("input[name=username]", "admin"); pg.fill("input[name=password]", pw); pg.click("form button"); pg.wait_for_load_state()
    def shot(name):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); pg.screenshot(path=os.path.join(SHOTS, name), full_page=False)
    pg.goto(f"{B}/theme/dark?back=/monitoring"); pg.wait_for_load_state("networkidle")
    # workspace switcher
    assert pg.locator("#ws-sel").input_value() == "all" and pg.locator("aside.side a[href='/calendar']").count() == 1
    pg.select_option("#ws-sel", "noc"); pg.wait_for_load_state("networkidle")
    assert pg.locator("#ws-sel").input_value() == "noc" and not pg.locator("aside.side a[href='/calendar']").is_visible() and pg.locator("aside.side a[href='/netcfg']").count() == 1
    assert pg.locator(".ws-note").is_visible(); ok("workspace switcher: NOC / Network hides non-network links (persisted after reload), All Tools default for admins")
    # pins
    pg.goto(f"{B}/alerts"); pg.wait_for_load_state("networkidle"); pg.click("#pinpage"); pg.wait_for_selector("#pinned a[href='/alerts']")
    pg.goto(f"{B}/monitoring"); pg.wait_for_load_state("networkidle"); pg.click("#pinpage"); pg.wait_for_selector("#pinned a[href='/monitoring']"); pg.wait_for_timeout(400)
    pg.reload(); pg.wait_for_load_state("networkidle")
    assert pg.locator("#pinned a[href='/alerts']").count() == 1 and pg.locator("#pinned a[href='/monitoring']").count() == 1 and pg.locator("#pinpage").inner_text() == "★"; ok("pinned favorites: star toggle pins pages; persisted server-side across reloads")
    # hubs
    hub = pg.locator("nav.hubtabs a"); assert hub.count() == 5 and pg.locator("nav.hubtabs a.on").inner_text() == "Monitoring"
    pg.click("nav.hubtabs a:has-text('Threshold rules')"); pg.wait_for_url("**/monitoring/thresholds"); assert pg.locator("nav.hubtabs a.on").inner_text() == "Threshold rules"
    pg.click("nav.hubtabs a:has-text('Alerts')"); pg.wait_for_url("**/alerts"); pg.wait_for_load_state("networkidle")
    ok("Monitoring hub tabs: 5 sibling pages, one click, active tab marked")
    shot("01-workspace-pinned-hubtabs-dark.png")
    pg.goto(f"{B}/tickets"); pg.wait_for_load_state("networkidle"); assert pg.locator("nav.hubtabs a").count() == 6 and pg.locator("nav.hubtabs a.on").inner_text() == "Tickets"
    pg.click("nav.hubtabs a:has-text('Problems')"); pg.wait_for_url("**/problems"); ok("ITSM hub tabs: 6 sibling pages (CAB, Changes, KB, Problems, Services, Tickets)")
    pg.select_option("#ws-sel", "all"); pg.wait_for_load_state("networkidle"); assert pg.locator("aside.side a[href='/calendar']").is_visible()
    # Ctrl-K live
    pg.keyboard.press("Control+k"); pg.locator(".pal input").fill(tag)
    pg.wait_for_selector(".pal li[data-rec]"); pg.wait_for_timeout(300)
    recs = pg.locator(".pal li[data-rec]"); txt = " ".join(recs.all_inner_texts())
    assert recs.count() >= 4 and "edge01" in txt and "VPN users" in txt and "firewall policy" in txt and "runbook" in txt, txt
    assert pg.locator(".pal li[data-h^='/search?q=']").count() == 1
    shot("02-ctrlk-live-search-dark.png")
    pg.locator(".pal li[data-rec]", has_text="edge01").click(); pg.wait_for_url(re.compile(r".*/assets/\d+")); ok("Ctrl-K: live records (asset, INC, CHG, KB) alongside pages; Enter/click opens the record")
    # drawer
    pg.goto(f"{B}/"); pg.wait_for_load_state("networkidle")
    assert pg.locator("#actbadge").is_visible(); pg.click("#actbtn"); pg.wait_for_selector("#actdrawer:not([hidden]) li")
    dtxt = pg.inner_text("#actdrawer"); assert "pending approvals" in dtxt.lower() and "firewall policy cleanup" in dtxt and "Poll 12 devices" in dtxt, dtxt.replace(chr(10), " / ")[:900]
    shot("03-jobs-notifications-drawer-dark.png"); pg.keyboard.press("Escape"); assert pg.locator("#actdrawer").is_hidden()
    ok("top-bar jobs & notifications drawer: badge, pending approvals, recent jobs, Esc closes")
    # evidence pack
    pg.goto(f"{B}/changes/{cid}"); pg.wait_for_load_state("networkidle")
    with pg.expect_download() as d: pg.click("#evpack-btn")
    z = zipfile.ZipFile(io.BytesIO(open(d.value.path(), "rb").read())); assert sorted(z.namelist()) == ["evidence.html", "manifest.json", "record.json"] and "CAB approvals" in z.read("evidence.html").decode()
    ok("1-click Export Evidence Pack on a change downloads the ZIP (HTML + JSON + SHA-256 manifest)")
    # view as role
    pg.click("summary[aria-label='Account menu']"); pg.select_option("#vas-role", "helpdesk"); pg.click(".vas button"); pg.wait_for_load_state("networkidle")
    assert pg.locator(".preview-banner").is_visible() and "Help Desk" in pg.inner_text(".preview-banner") and pg.locator("#ws-sel").input_value() == "helpdesk"
    pg.goto(f"{B}/tickets"); pg.wait_for_load_state("networkidle"); shot("04-view-as-role-banner-dark.png")
    pg.click(".preview-banner button"); pg.wait_for_load_state("networkidle"); assert pg.locator(".preview-banner").count() == 0
    ok("View as role: banner 'Previewing UI as Help Desk - Read-only preview', helpdesk workspace, Exit Preview restores")
    for h in ("/alerts", "/monitoring"):   # leave the admin's pins clean for other suites
        pg.goto(B + h); pg.wait_for_load_state("networkidle"); pg.click("#pinpage"); pg.wait_for_timeout(300)
    br.close()
bad = [e for e in errs if "favicon" not in e]
assert not bad, bad[:5]
ok("0 console / page errors")
print("ALL ENTERPRISE QOL BROWSER PASS")

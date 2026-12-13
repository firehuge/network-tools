"""ITSM Phase 1 browser E2E (real headless browser, isolated server only): service catalogue add + detail, new Incident with
impact x urgency, SLA badge on the record, classification panel, P1 war room (commander, timeline, status page post), change
record ITSM panel (freeze warning, 1-click maintenance window), CAB agenda, SLA policies. Zero page / console errors.
Optional dark-mode screenshots: E2E_SHOTS=<dir>. Usage: MMIT_PWFILE=... python tests/e2e_ticketing_itil_browser.py BASE"""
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
db = sqlite3.connect(os.environ["E2E_DB"], timeout=20); db.row_factory = sqlite3.Row
tag = "itx" + dt.datetime.now().strftime("%H%M%S")
aid = db.execute("INSERT INTO assets(name, ip, type, status, demo, owner_group) VALUES(?,?,?,?,0,?)", (tag + "-mail01", "10.77.0.5", "Server", "up", "Server")).lastrowid
cid = db.execute("INSERT INTO changes(title,change_type,risk,requester,start,end,status,impl_plan,backout,test_plan) VALUES(?,?,?,?,?,?,?,?,?,?)",
                 (tag + " patch mail cluster", "Normal", "High", "admin", "2027-04-02 22:00", "2027-04-02 23:30", "Draft", "1. drain 2. patch", "rollback snapshot", "send test mail")).lastrowid
db.execute("INSERT INTO change_items(change_id, kind, ref_id) VALUES(?,?,?)", (cid, "asset", aid))
db.execute("INSERT INTO change_freeze(name,start,end,reason,who) VALUES(?,?,?,?,?)", (tag + " freeze", "2027-04-01 00:00", "2027-04-03 00:00", "quarter close", "admin"))
db.commit()

with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    ctx = br.new_context(base_url=B, viewport={"width": 1440, "height": 950}); page = ctx.new_page(); page.set_default_timeout(15000)
    page.on("console", lambda m: m.type == "error" and errs.append("console: " + m.text[:200]))
    page.on("pageerror", lambda e: errs.append("pageerror: " + str(e)[:200]))
    page.goto("/login"); page.fill("input[name=username]", "admin"); page.fill("input[name=password]", pw); page.click("form[action='/login'] button.btn"); page.wait_for_load_state("networkidle")
    def shot(name):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); page.screenshot(path=os.path.join(SHOTS, name), full_page=False)
    page.goto("/theme/dark?back=/"); page.wait_for_load_state("networkidle")

    # service catalogue
    page.goto("/services")
    if not page.locator("#new-service").get_attribute("open") is not None: page.click("#new-service summary")
    page.fill("#new-service input[name=name]", tag + " Email"); page.select_option("#new-service select[name=owner_group]", "Server")
    page.select_option("#new-service select[name=tier]", index=1); page.select_option("#new-service select[name=sla_policy]", "Mission critical")
    page.fill("#new-service input[name=customer_scope]", "All staff"); page.click("#new-service button.btn"); page.wait_for_load_state("networkidle")
    assert "/services/" in page.url and page.locator("h1").inner_text().endswith("Email"); sid = int(page.url.split("/services/")[1].split("?")[0])
    page.click("a[href='#tab-assets']"); page.select_option("select[name=asset_ids]", str(aid)); page.click("form[action$='/assets'] button.btn.sm >> nth=-1"); page.wait_for_load_state("networkidle")
    assert tag + "-mail01" in page.content(); ok("service catalogue: add service (owner, tier, SLA policy, scope) and link a CMDB asset")

    # new incident with impact x urgency
    page.goto(f"/tickets/new?asset_id={aid}"); page.fill("input[name=title]", tag + " mail outage")
    page.click("#itsm-new summary"); page.select_option("select[name=impact]", "High"); page.select_option("select[name=urgency]", "High")
    page.select_option("#itsm-new select[name=service_id]", str(sid)); page.click("button[form=tnew]"); page.wait_for_load_state("networkidle")
    tid = int(re.search(r"/tickets/(\d+)", page.url).group(1)); h = page.locator("h1").inner_text()
    assert re.match(r"INC-\d{4}", h) and "SLA" in page.locator("#sla-badge").inner_text()
    row = db.execute("SELECT priority, sla_policy FROM tickets WHERE id=?", (tid,)).fetchone(); assert row["priority"] == "P1" and row["sla_policy"] == "Mission critical"
    ok("new Incident: impact High x urgency High -> P1 with INC key, live SLA badge, service SLA policy applied")
    page.goto("/services"); shot("01-services-dark.png")
    page.goto(f"/tickets/{tid}"); page.locator("#itsm details").evaluate("el => el.open = true"); shot("02-ticket-sla-dark.png")
    page.goto("/tickets"); assert "INC-" in page.content(); shot("02b-tickets-list-dark.png")

    # war room
    page.goto(f"/tickets/{tid}"); page.goto(f"/tickets/{tid}/war-room"); page.wait_for_load_state("networkidle")
    assert "war-room" in page.url
    page.select_option("select[name=commander]", "admin"); page.click("form[action$='/commander'] button"); page.wait_for_load_state("networkidle")
    page.fill("textarea[name=body] >> nth=0", "Failing over to secondary mail relay"); page.select_option("select[name=kind]", "Decision"); page.click("form[action$='/event'] button"); page.wait_for_load_state("networkidle")
    page.fill("form[action$='/status'] textarea[name=body]", "Email is degraded; failover in progress"); page.select_option("form[action$='/status'] select[name=status]", "Identified")
    page.click("#wr-post"); page.wait_for_load_state("networkidle")
    tl = page.locator("#wr-timeline").inner_text(); assert "Failing over" in tl and "Status page (Identified)" in tl and page.locator("#wr-ic").inner_text() == "admin"
    assert db.execute("SELECT COUNT(*) FROM sp_incidents WHERE ticket_id=?", (tid,)).fetchone()[0] == 1
    shot("04-war-room-dark.png"); ok("P1 war room: commander, decision logged, 1-click status page post shows on the timeline")

    # change record panel
    page.goto(f"/changes/{cid}"); assert page.locator("#freeze-warn").is_visible() and "freeze" in page.locator("#freeze-warn").inner_text()
    page.click("#mw-create"); page.wait_for_load_state("networkidle")
    assert "Maintenance window #" in page.locator("#itsm-change").inner_text(); ok("change: freeze warning banner + 1-click maintenance window for the change")
    # request approval is blocked inside a freeze (readiness gate), so seed the pending CAB step directly
    db.execute("UPDATE changes SET status='Pending Approval' WHERE id=?", (cid,))
    db.execute("INSERT INTO change_approvals(change_id,step,group_name,decision,label) VALUES(?,1,'Admin','Pending','CAB (change advisory board)')", (cid,)); db.commit()
    page.goto("/change/cab"); assert tag + " patch mail cluster" in page.content() and "freeze" in page.content()
    shot("03-change-cab-dark.png")
    page.goto(f"/changes/{cid}"); shot("03b-change-record-dark.png"); ok("CAB agenda lists the requested change with its freeze flag")
    page.goto("/itsm/sla"); assert "Priority matrix" in page.content(); ok("SLA policies page renders")
    br.close()
assert not errs, errs; ok("zero console / page errors")
print("ALL TICKETING ITIL BROWSER PASS")

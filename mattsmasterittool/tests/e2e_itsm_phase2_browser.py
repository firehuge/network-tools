"""ITSM Phase 2 browser E2E (real headless browser, isolated server only): ticket record renders full width with every tab (layout
regression: an extra </div> closed <main> early), Problem / RCA spawn from a P1 incident (5-Whys, corrective action, publish known
error, RCA report), knowledge base (audience, review workflow, stale flag), self-service portal for a customer (no staff sidebar,
Self-Service KB only, submit an issue). Zero page / console errors. Optional dark screenshots: E2E_SHOTS=<dir>.
Usage: MMIT_PWFILE=... python tests/e2e_itsm_phase2_browser.py BASE"""
import os, re, sys, sqlite3, datetime as dt
sys.path.insert(0, ".")
from tests.isolation import require_isolated; require_isolated()
from tests.e2e_skip import skip
if os.environ.get("E2E_PLAYWRIGHT_SITE"): sys.path.append(os.environ["E2E_PLAYWRIGHT_SITE"])
try:
    from playwright.sync_api import sync_playwright
except Exception:
    skip("playwright not installed (pip install playwright)")
from app.db import hashpw
B = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8811").rstrip("/")
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
SHOTS = os.environ.get("E2E_SHOTS", "")
ok = lambda m: print("PASS", m)
errs = []
db = sqlite3.connect(os.environ["E2E_DB"], timeout=20); db.row_factory = sqlite3.Row
tag = "p2x" + dt.datetime.now().strftime("%H%M%S")
oid = db.execute("INSERT INTO orgs(name, parent_id, ts) VALUES(?, NULL, '2026-01-01')", (tag + " Customer",)).lastrowid
cu = tag + "_req"; CPW = "Portal-Pass-2026!x"
db.execute("INSERT INTO users(username,pw_hash,name,email,groups,source) VALUES(?,?,?,?,?,'local')", (cu, hashpw(CPW), "Pat Requester", cu + "@e2e.local", "Customer"))
db.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,?)", (cu, oid, "operator"))
aid = db.execute("INSERT INTO assets(name, ip, type, status, demo, owner_group, org_id) VALUES(?,?,?,?,0,?,?)", (tag + "-relay01", "10.77.0.9", "Server", "up", "Server", oid)).lastrowid
tid = db.execute("INSERT INTO tickets(title,description,requester,group_name,priority,status,created,org_id,asset_id) VALUES(?,?,?,?,?,?,datetime('now','localtime'),?,?)",
                 (tag + " Email relay outage", "Outbound mail queued; users cannot send", "admin", "Server", "P1", "In Progress", oid, aid)).lastrowid
db.execute("INSERT INTO ticket_notes(ticket_id,ts,author,note,kind,visibility) VALUES(?,datetime('now','localtime'),'admin','Relay certificate expired at 02:00','note','internal')", (tid,))
db.execute("INSERT INTO kb_articles(title,kind,body,tags,status,created,updated,who,org_id,audience,next_review) VALUES(?,?,?,?,?,datetime('now'),datetime('now'),'admin',?,?,?)",
           ("How to send mail while the relay is down", "Article", "## Steps\n1. Use webmail\n2. Retry later", "email,relay", "Published", oid, "Self-Service", "2027-12-31"))
db.execute("INSERT INTO kb_articles(title,kind,body,tags,status,created,updated,who,org_id,audience,next_review) VALUES(?,?,?,?,?,datetime('now'),datetime('now'),'admin',?,?,?)",
           ("Relay certificate rotation runbook", "Runbook", "## Steps\n- [ ] renew cert\n- [ ] restart relay", "email,relay", "Published", oid, "Internal", "2025-01-01"))
db.commit()

with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    def ctx(user, pwd):
        c = br.new_context(viewport={"width": 1440, "height": 1000}, color_scheme="dark"); pg = c.new_page()
        pg.on("pageerror", lambda e: errs.append(f"pageerror {e}")); pg.on("console", lambda m: errs.append(f"console {m.text}") if m.type == "error" else None)
        pg.goto(B + "/login"); pg.fill("input[name=username]", user); pg.fill("input[name=password]", pwd); pg.click("form button"); pg.wait_for_load_state()
        return pg
    def shot(pg, name):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); pg.screenshot(path=os.path.join(SHOTS, name), full_page=False)
    pg = ctx("admin", pw)
    for theme in ("light", "dark"):
        pg.goto(f"{B}/theme/{theme}?back=/tickets/{tid}"); pg.goto(f"{B}/tickets/{tid}"); pg.wait_for_load_state("networkidle")
        mw = pg.locator("main").bounding_box()["width"]; tw = pg.locator(".tabs").bounding_box()["width"]; gw = pg.locator(".rec-grid").first.bounding_box()["width"]
        assert mw > 900 and tw > 800 and gw > 800, (theme, mw, tw, gw)
        assert pg.evaluate("document.querySelectorAll('main section.tab').length") == 4 and pg.locator(".tabs a").count() == 4
        assert pg.evaluate("document.querySelectorAll('.shell > section, .shell > form').length") == 0
        for t in ("Notes", "Related", "Approvals", "History"): assert pg.locator(".tabs a", has_text=t).is_visible()
    ok(f"ticket record full width in light + dark (main {mw:.0f}px, tabs {tw:.0f}px), 4 tabs inside <main>")
    pg.click(".tabs a:has-text('Related')"); assert pg.locator("#tab-related .kb-sugg").is_visible() and "How to send mail" in pg.locator("#tab-related").inner_text()
    ok("Related tab shows KB suggestions with Attach & share")
    pg.click(".tabs a:has-text('Notes')"); shot(pg, "01-ticket-fixed-dark.png")
    pg.locator("#itsm-p2 button:has-text('Create Problem / RCA')").click(); pg.wait_for_load_state()
    assert re.search(r"/problems/\d+", pg.url) and "PRB-" in pg.locator("h1").inner_text(); pid = int(re.search(r"/problems/(\d+)", pg.url).group(1))
    ok("1-click Create Problem / RCA from the P1 incident")
    pg.fill("textarea[name=root_cause]", "Relay TLS certificate expired; no expiry monitoring"); pg.fill("textarea[name=workaround]", "Send through webmail until the relay is fixed")
    pg.fill("textarea[name=timeline]", "02:00 cert expired; 07:30 first user report; 08:10 P1 declared"); pg.click("button[form=prbform]"); pg.wait_for_load_state()
    for w, a in (("Why 1?", "Relay rejected TLS handshakes"), ("Why 2?", "Its certificate expired"), ("Why 3?", "Nobody monitored expiry")):
        pg.fill("#rca input[name=why]", w); pg.fill("#rca input[name=answer]", a); pg.click("#rca form:has(input[name=answer]) button"); pg.wait_for_load_state()
    pg.fill("#rca input[name=title]", "Add certificate expiry monitoring for relays"); pg.fill("#rca input[name=due]", "2027-02-01"); pg.click("#rca form:has(input[name=due]) button"); pg.wait_for_load_state()
    assert pg.locator("ol.whys li").count() == 3 and "Add certificate expiry" in pg.locator("#prb-actions").inner_text()
    ok("RCA: root cause, timeline, 3 whys, corrective action saved")
    pg.click(".tabs a:has-text('Known error')"); pg.click("button:has-text('Publish known error to KB')"); pg.wait_for_load_state()
    assert "Known Error" in pg.locator("#prb-status").inner_text(); ok("known error published to KB (status Known Error)")
    pg.goto(f"{B}/problems/{pid}#rca"); pg.wait_for_load_state("networkidle"); shot(pg, "02-problems-rca-dark.png")
    rp = pg.context.new_page(); rp.goto(f"{B}/problems/{pid}/report"); assert "Root Cause Analysis" in rp.inner_text("#rca-report") and "Nobody monitored expiry" in rp.inner_text("#rca-report"); rp.close()
    ok("RCA report renders")
    pg.goto(f"{B}/kb"); pg.wait_for_load_state("networkidle")
    assert pg.locator("#kb-attention").is_visible() and "Review overdue" in pg.inner_text("#kb-table")
    shot(pg, "03-kb-dark.png"); ok("KB list: audience column, review-overdue flag, attention bar")
    pg.goto(f"{B}/problems"); assert "PRB-" in pg.inner_text("#prb-table"); ok("problems list")
    cp = ctx(cu, CPW)
    cp.goto(f"{B}/portal"); cp.wait_for_load_state("networkidle")
    assert cp.locator("aside.side").count() == 0 and cp.locator(".portal-top").is_visible()
    txt = cp.inner_text("main"); assert "How to send mail" in txt and "rotation runbook" not in txt
    cp.fill("input[name=title]", "Cannot send email from my laptop"); cp.fill("textarea[name=description]", "Messages stay in the outbox"); cp.click("#portal-new button"); cp.wait_for_load_state()
    assert "/portal/t/" in cp.url and "INC-" in cp.inner_text("h1"); ok("portal: customer submits an issue (INC) and lands on the request")
    cp.goto(f"{B}/portal"); cp.wait_for_load_state("networkidle"); assert "Cannot send email" in cp.inner_text("#portal-mine"); shot(cp, "04-portal-dark.png")
    ok("portal: no staff sidebar, Self-Service KB only, my requests list")
    br.close()
bad = [e for e in errs if "favicon" not in e]
assert not bad, bad[:5]
ok("0 console / page errors")
print("ALL ITSM PHASE 2 BROWSER PASS")

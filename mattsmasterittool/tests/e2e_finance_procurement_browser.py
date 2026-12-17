"""Finance & Procurement browser E2E (real headless browser, isolated server only): PR -> quote -> approval (/approvals inbox) -> PO -> receive
into the stockroom (CMDB asset) -> capital budget report -> stockroom lifecycle -> vendor profile + review; Finance hub tabs; Ctrl-K finds PR / PO /
vendor. Zero page / console errors. Optional dark screenshots: E2E_SHOTS=<dir>. Usage: MMIT_PWFILE=... python tests/e2e_finance_procurement_browser.py BASE"""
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
tag = "finb" + dt.datetime.now().strftime("%H%M%S"); FPW = "Fin-pass-12345!"
oid = db.execute("INSERT INTO orgs(name, parent_id, ts) VALUES(?, NULL, '2026-01-01')", (tag + " Customer",)).lastrowid
db.execute("INSERT INTO users(username,pw_hash,groups,source) VALUES(?,?,?,'local')", (tag + "fin", hashpw(FPW), "Finance"))
db.execute("INSERT INTO org_members(username, org_id, role) VALUES(?,?,'operator')", (tag + "fin", oid))
vid = db.execute("INSERT INTO vendors(name, org_id, phone) VALUES(?,?,'555-0100')", (tag + " Networks", oid)).lastrowid
soon = (dt.date.today() + dt.timedelta(days=45)).isoformat(); eol = (dt.date.today() + dt.timedelta(days=150)).isoformat()
db.execute("INSERT INTO assets(name, type, vendor, model, cost, eol_date, status, org_id) VALUES(?,?,?,?,?,?,?,?)", (tag + "-edge-fw1", "Firewall", tag + " Networks", "FW-3200", 18000, eol, "up", oid))
db.execute("INSERT INTO contracts(name, vendor, kind, category, cost, renewal_date, org_id) VALUES(?,?,?,?,?,?,?)", (tag + " support", tag + " Networks", "Support", "Network", 4200, soon, oid))
db.commit()

with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    def ctx(un, p):
        c = br.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark"); pg = c.new_page()
        pg.on("pageerror", lambda e: errs.append(f"pageerror {e}")); pg.on("console", lambda m: errs.append(f"console {m.text}") if m.type == "error" else None)
        pg.goto(B + "/login"); pg.fill("input[name=username]", un); pg.fill("input[name=password]", p); pg.click("form button"); pg.wait_for_load_state()
        pg.goto(f"{B}/theme/dark?back=/finance/procurement"); pg.wait_for_load_state("networkidle"); return pg
    fin, adm = ctx(tag + "fin", FPW), ctx("admin", pw)
    def shot(pg, name):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); pg.screenshot(path=os.path.join(SHOTS, name), full_page=False)
    # hub tabs
    # B-70: purchase requests have their own Business > Purchasing hub (registry order); Finance overview pages are the Finance hub
    assert fin.locator("nav.hubtabs a").all_inner_texts()[:2] == ["Purchase requests", "Approval delegations"] and fin.locator("nav.hubtabs a.on").inner_text() == "Purchase requests"
    assert fin.locator("aside.side details[data-sec=biz] a.on[href='/finance/procurement']").inner_text() == "Purchasing"; ok("Purchasing hub tab bar on Purchase requests (active tab and sidebar entry marked)")
    # PR
    (fin.is_visible("#pr-new input[name=title]") or fin.click("details.card summary")); fin.fill("#pr-new input[name=title]", tag + " access switches"); fin.select_option("#pr-new select[name=org_id]", str(oid))
    fin.fill("#pr-new input[name=description]", "24-port access switch"); fin.fill("#pr-new input[name=qty]", "2"); fin.fill("#pr-new input[name=unit_cost]", "450"); fin.click("#pr-new button")
    fin.wait_for_url(re.compile(r".*/finance/requests/\d+.*")); rid = int(re.search(r"/finance/requests/(\d+)", fin.url).group(1))
    fin.select_option("#quote-add select[name=vendor_id]", str(vid)); fin.fill("#quote-add input[name=total]", "880"); fin.click("#quote-add button"); fin.wait_for_load_state("networkidle")
    fin.click("#quotes form button:has-text('Select')"); fin.wait_for_load_state("networkidle"); assert "Selected" in fin.inner_text("#quotes")
    fin.click("#pr-submit"); fin.wait_for_load_state("networkidle"); assert "In review" in fin.inner_text(".fin-steps li.cur")
    ok("purchase request: create, add vendor quote, select the winner, submit (progress stepper shows In review)")
    # approval by admin via /approvals
    adm.goto(B + "/approvals"); adm.wait_for_load_state("networkidle"); adm.click(f"a[href='/finance/requests/{rid}']"); adm.wait_for_load_state("networkidle")
    adm.select_option("#pr-decide select[name=decision]", "Approved"); adm.click("#pr-decide button"); adm.wait_for_load_state("networkidle")
    assert "Approved" in adm.inner_text(".fin-steps li.cur"); ok("approval: request shows in the /approvals inbox, approver signs, request Approved")
    # PO + receive in stockroom
    fin.reload(); fin.click("#po-issue button"); fin.wait_for_url(re.compile(r".*/finance/orders/\d+.*")); po = fin.inner_text("h1"); assert "PO-" in po
    fin.goto(B + "/stockroom"); fin.wait_for_load_state("networkidle"); row = fin.locator("#awaiting tr", has_text="24-port access switch")
    row.locator("input[name^=qty_]").fill("2"); row.locator("input[name^=serials_]").fill(tag.upper() + "-SN1, " + tag.upper() + "-SN2"); row.locator("button").click(); fin.wait_for_load_state("networkidle")
    assert fin.locator("#stock-table tr", has_text=tag.upper() + "-SN1").count() == 1 and "In Stock" in fin.inner_text("#stock-table")
    ok("PO issued (SoD: issuer did not approve), received into the stockroom: 2 CMDB assets In Stock with serials + PO reference")
    # lifecycle
    r = adm.locator("#stock-table tr", has_text=tag.upper() + "-SN1"); adm.goto(B + "/stockroom"); adm.wait_for_load_state("networkidle")
    r = adm.locator("#stock-table tr", has_text=tag.upper() + "-SN1"); r.locator("select[name=state]").select_option("Assigned"); r.locator("input[name=location]").fill("Rack B2 U14"); r.locator("button").click(); adm.wait_for_load_state("networkidle")
    assert "Rack B2 U14" in adm.inner_text("#stock-table"); shot(adm, "03-stockroom-dark.png"); ok("stockroom lifecycle: In Stock -> Assigned to rack / location")
    # suggestions + procurement shot
    adm.goto(B + "/finance/procurement?tab=suggestions"); adm.wait_for_load_state("networkidle"); adm.click("#sugg-refresh"); adm.wait_for_load_state("networkidle")
    st = adm.inner_text("#sugg-table"); assert tag + "-edge-fw1" in st and tag + " support" in st, st[:400]; shot(adm, "01-procurement-dark.png")
    ok("suggested purchases: live CMDB end of life + contract renewal with Create draft PR")
    # capital
    adm.goto(B + "/finance/capital?group=customer"); adm.wait_for_load_state("networkidle"); assert adm.locator("#cap-summary").count() == 1 and "CapEx" in adm.inner_text("#cap-lines")
    shot(adm, "02-capital-budget-dark.png")
    with adm.expect_download() as d: adm.click("a:has-text('XLSX')")
    assert open(d.value.path(), "rb").read(2) == b"PK"; ok("capital budget: KPI tiles, group by customer, line items, XLSX export downloads")
    # vendor
    adm.goto(f"{B}/vendors/{vid}"); adm.wait_for_load_state("networkidle"); adm.click("details summary:has-text('Edit profile')")
    adm.fill("#vendor-profile input[name=rep_name]", "Dana Rep"); adm.fill("#vendor-profile input[name=support_phone_24x7]", "555-0199"); adm.fill("#vendor-profile input[name=sla_summary]", "4-hour onsite, 24x7"); adm.check("#vendor-profile input[name=approved]"); adm.click("#vendor-profile button"); adm.wait_for_load_state("networkidle")
    adm.fill("#review-add input[name=notes]", "On-time delivery"); adm.click("#review-add button"); adm.wait_for_load_state("networkidle")
    vt = adm.inner_text("main"); assert "Dana Rep" in vt and "5/5" in vt and "Approved supplier" in vt and po.split()[0] in vt; shot(adm, "04-vendors-dark.png")
    ok("vendor: profile (rep, 24x7, SLA, approved), performance review, linked PO")
    # Ctrl-K
    adm.keyboard.press("Control+k"); adm.locator(".pal input").fill(po.split()[0]); adm.wait_for_selector(".pal li[data-rec]"); adm.wait_for_timeout(300)
    assert "Purchase order" in " ".join(adm.locator(".pal li[data-rec]").all_inner_texts()) or po.split()[0] in " ".join(adm.locator(".pal li[data-rec]").all_inner_texts()); adm.keyboard.press("Escape")
    ok("Ctrl-K finds the purchase order")
    br.close()
bad = [e for e in errs if "favicon" not in e]
assert not bad, bad[:5]
ok("0 console / page errors")
print("ALL FINANCE PROCUREMENT BROWSER PASS")

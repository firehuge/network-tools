"""0.37 Monitoring Batch 1 browser E2E (real headless Chrome, isolated server only): /alerts tabs + counts, acknowledge, assign,
note, snooze, bulk acknowledge; /monitoring KPI tiles, CPU/Mem/Disk bars, auto-refresh (localStorage, pauses while selected),
quick + bulk poll; /noc wallboard overview + live topology + theme toggle; asset chart range switcher + hover tooltip.
Zero page / console errors. Optional screenshots: E2E_SHOTS=<dir>.
Usage: MMIT_PWFILE=... python tests/e2e_monitoring_noc_browser.py BASE"""
import os, re, sys, sqlite3, datetime as dt, time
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

# ---- seed (platform-owned rows: the e2e admin is a global admin)
db = sqlite3.connect(os.environ["E2E_DB"], timeout=20); db.row_factory = sqlite3.Row
now = dt.datetime.now().replace(microsecond=0)
def ins(sql, a=()): cur = db.execute(sql, a); return cur.lastrowid
tag = "nocx" + now.strftime("%H%M%S")
fw = ins("INSERT INTO assets(name, ip, type, status, last_seen, demo, agent_token) VALUES(?,?,?,?,?,0,?)", (tag + "-edge-fw", "10.77.0.1", "Firewall", "down", str(now - dt.timedelta(minutes=2)), tag + "t1"))
sv = ins("INSERT INTO assets(name, ip, type, status, last_seen, cpu, mem, disk, demo, agent_token) VALUES(?,?,?,?,?,?,?,?,0,?)", (tag + "-app01", "10.77.0.10", "Server", "warn", str(now), 37, 92.4, 61, tag + "t2"))
sv2 = ins("INSERT INTO assets(name, ip, type, status, last_seen, cpu, mem, disk, demo, agent_token) VALUES(?,?,?,?,?,?,?,?,0,?)", (tag + "-db01", "10.77.0.11", "Server", "up", str(now), 12, 48, 33, tag + "t3"))
for a in (sv, sv2): ins("INSERT INTO agents(asset_id, hostname, revoked, last_seen, platform, version) VALUES(?,?,0,?,'rhel','2.4.2')", (a, tag + ("-app01" if a == sv else "-db01"), str(now)))
ins("INSERT INTO device_creds(asset_id, method, vendor, host, port, creds_enc, enabled) VALUES(?, 'api', 'paloalto', '10.77.0.1', 443, '', 1)", (fw,))
for i in range(0, 60 * 24 * 2, 2):
    t = str(now - dt.timedelta(minutes=i))
    db.execute("INSERT INTO metrics(asset_id, ts, source, cpu, mem, disk, raw) VALUES(?,?,?,?,?,?,'{}')", (sv, t, "agent", 30 + (i % 47), 70 + (i % 23), 60.0))
A = [ins("INSERT INTO alerts(ts, kind, severity, message, delivered, asset_id) VALUES(?,?,?,?,?,?)", (str(now - dt.timedelta(minutes=m)), k, s, msg, "logged-only", aid))
     for m, k, s, msg, aid in ((1, "DEVICE_DOWN", "critical", f"Host unreachable: {tag}-edge-fw (10.77.0.1) did not answer API", fw),
                               (3, "DEVICE_WARN", "warning", f"{tag}-app01 memory 92%", sv), (5, "SYSLOG_RULE", "high", f"{tag} IPsec tunnel to branch down", None),
                               (7, "SYSLOG_RULE", "high", f"{tag} BGP neighbor flap", None))]
db.commit()

with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    ctx = br.new_context(base_url=B, viewport={"width": 1440, "height": 950}); page = ctx.new_page(); page.set_default_timeout(15000)
    page.on("console", lambda m: m.type == "error" and errs.append("console: " + m.text[:200]))
    page.on("pageerror", lambda e: errs.append("pageerror: " + str(e)[:200]))
    page.goto("/login"); page.fill("input[name=username]", "admin"); page.fill("input[name=password]", pw); page.click("form[action='/login'] button.btn"); page.wait_for_load_state("networkidle")
    def waitjs(expr, timeout=12000):
        end = time.time() + timeout / 1000
        while time.time() < end:
            if page.evaluate(expr): return
            page.wait_for_timeout(200)
        raise AssertionError("timeout waiting for " + expr)
    def shot(name):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); page.screenshot(path=os.path.join(SHOTS, name), full_page=False)
    page.goto("/theme/dark?back=/"); page.wait_for_load_state("networkidle")
    def jc(loc): loc.evaluate("el => el.click()")   # sticky table headers can overlap a scrolled row; click the element itself
    def jcn(loc):
        with page.expect_navigation(): jc(loc)
    def tabn(k): return int(page.locator(f".al-tab[data-tab={k}] .al-n").inner_text())

    # ---- /alerts
    # The shared full-run server keeps its background ticks running, and they can raise a real alert on the seeded
    # down firewall / agents mid-run (seen as 5 instead of 4). Count only what this test controls: every seeded alert
    # must be Open, and any extra open alert matching the tag is reported and treated as a fixed offset.
    page.goto(f"/alerts?q={tag}"); o0 = tabn("open")
    X = o0 - 4
    assert X >= 0 and all(page.locator(f"tr[data-alert='{a}']").count() == 1 for a in A), o0
    if X: print("NOTE: %d background alert(s) matched the tag; counts offset by %d" % (X, X))
    assert page.locator(f"tr[data-alert='{A[0]}']").count() == 1 and page.locator(".al-tab.on").inner_text().startswith("Open")
    shot("01-alerts-dark.png")
    jcn(page.locator(f"tr[data-alert='{A[0]}'] button[value=ack]")); page.wait_for_load_state("networkidle")
    assert "acknowledged" in page.content() and tabn("open") == 3 + X and tabn("acked") == 1
    ok("/alerts: tabs with counts; Acknowledge moves the alert to Acknowledged")
    page.goto(f"/alerts?q={tag}&tab=acked"); row = page.locator(f"tr[data-alert='{A[0]}']")
    jc(row.locator("details.al-more summary")); row.locator("select[name=assignee]").select_option("admin"); jcn(row.locator("form:has(input[value=assign]) button")); page.wait_for_load_state("networkidle")
    row = page.locator(f"tr[data-alert='{A[0]}']"); assert "admin" in row.inner_text()
    jc(row.locator("details.al-more summary")); row.locator("textarea[name=note]").fill("Carrier ticket opened, ETA 30 min"); jcn(row.locator("form:has(input[value=note]) button")); page.wait_for_load_state("networkidle")
    assert "1 note(s)" in page.locator(f"tr[data-alert='{A[0]}']").inner_text()
    ok("Assign and Add note from the row menu")
    page.goto(f"/alerts?q={tag}"); row = page.locator(f"tr[data-alert='{A[1]}']")
    jc(row.locator("details.al-more summary")); row.locator("form:has(input[value=snooze]) select[name=snooze]").select_option("4h"); jcn(row.locator("form:has(input[value=snooze]) button")); page.wait_for_load_state("networkidle")
    assert tabn("snoozed") == 1 and page.locator(f"tr[data-alert='{A[1]}']").count() == 0
    ok("Snooze 4h hides it from Open and counts it under Snoozed")
    jc(page.locator(f"tr[data-alert='{A[2]}'] .al-cb")); jc(page.locator(f"tr[data-alert='{A[3]}'] .al-cb"))
    assert page.locator("#al-sel").inner_text() == "2 selected"
    page.click("#al-bulk button[value=ack]"); page.wait_for_load_state("networkidle")
    assert "2 alert(s) acknowledged" in page.content() and tabn("open") == 0 + X and tabn("acked") == 3
    ok("Bulk acknowledge with checkboxes")
    page.goto("/"); assert page.locator("a[href='/alerts']", has_text="Alerts inbox").count() == 1; ok("Home 'Latest alerts' links to /alerts")

    # ---- /monitoring
    page.evaluate("localStorage.removeItem('mmit.monitoring.refresh')")
    page.goto(f"/monitoring?q={tag}")
    assert page.locator("#mon-kpis .kpi").count() == 4 and int(page.locator(".kpi[data-k=down] .kn").inner_text()) >= 1
    row = page.locator(f"tr[data-asset='{sv}']"); assert row.locator(".mb-f.r").count() == 1 and "92%" in row.inner_text()
    assert page.locator(f"tr[data-asset='{fw}'] .mb-na").count() == 3
    assert page.locator(f"tr[data-asset='{fw}'] a[href='/logs?asset_id={fw}']").count() == 1
    shot("02-monitoring-dark.png")
    ok("/monitoring: 4 KPI tiles, CPU/Mem/Disk bars (— when uncollected), quick actions incl. host logs")
    page.select_option("#mon-refresh", "30"); assert page.evaluate("localStorage.getItem('mmit.monitoring.refresh')") == "30"
    page.reload(); assert page.locator("#mon-refresh").input_value() == "30"
    db.execute("UPDATE assets SET mem=55 WHERE id=?", (sv,)); db.commit()
    page.evaluate("window.mmitMonRefresh()"); waitjs(f"document.querySelector(\"tr[data-asset='{sv}']\").innerText.indexOf('55%')>=0")
    jc(page.locator(f"tr[data-asset='{sv2}'] .mon-c")); db.execute("UPDATE assets SET mem=56 WHERE id=?", (sv,)); db.commit()
    page.evaluate("window.mmitMonRefresh()"); page.wait_for_timeout(1200)
    assert "55%" in page.locator(f"tr[data-asset='{sv}']").inner_text() and "paused" in page.locator("#mon-upd").inner_text()
    jc(page.locator(f"tr[data-asset='{sv2}'] .mon-c")); page.select_option("#mon-refresh", "0")
    ok("auto-refresh: remembered in localStorage, swaps live rows, pauses while devices are selected")
    jcn(page.locator(f"tr[data-asset='{sv}'] form[action$='/poll-now'] button")); page.wait_for_load_state("networkidle")
    assert "agent reports on its own" in page.content()
    page.goto(f"/monitoring?q={tag}"); jc(page.locator("#mon-all")); assert page.locator("#mon-sel").inner_text() == "3 selected"
    page.click("#mon-bulk button[value=poll]"); page.wait_for_load_state("networkidle"); assert "Polling 3 device(s) in the background" in page.content()
    ok("Poll now + Bulk poll now")

    # ---- /noc
    page.goto("/noc"); assert page.locator("html").get_attribute("data-noc-theme") == "dark"
    assert page.locator("#nb-bad").inner_text().count(tag) >= 2 and int(page.locator("[data-k=down]").inner_text()) >= 1
    shot("03-noc-dark.png")
    page.evaluate("window.mmitNocPull()"); page.wait_for_timeout(800)
    page.click("#nb-t-tp"); assert page.locator("#nb-svg circle").count() >= 3
    page.click("#nb-theme"); assert page.locator("html").get_attribute("data-noc-theme") == "light"; page.click("#nb-theme"); page.click("#nb-t-ov")
    ok("/noc: KPIs, down/warning list, live JSON refresh, topology view, light/dark toggle")

    # ---- asset chart
    page.goto(f"/assets/{sv}"); page.wait_for_selector(".mc-line-cpu", state="attached")
    assert "24h" in page.locator(".mc-note").inner_text() and "5-minute averages" in page.locator(".mc-note").inner_text()
    page.click("[data-range='1h']"); waitjs("document.querySelector('.mc-note').textContent.indexOf('last 1h')>=0")
    assert "raw samples" in page.locator(".mc-note").inner_text()
    page.click("[data-range='7d']"); waitjs("document.querySelector('.mc-note').textContent.indexOf('last 7d')>=0")
    page.uncheck("[data-series=disk]"); assert page.locator(".mc-line-disk").count() == 0 and page.locator(".mc-line-mem").count() == 1
    page.check("[data-series=disk]"); page.click("[data-range='24h']"); waitjs("document.querySelector('.mc-note').textContent.indexOf('last 24h')>=0")
    page.locator("#mchart").scroll_into_view_if_needed()
    bb = page.locator(".mc-hit").bounding_box(); page.mouse.move(bb["x"] + bb["width"] * 0.7, bb["y"] + bb["height"] / 2)
    waitjs("!document.querySelector('.mc-tip').hidden"); tip = page.locator(".mc-tip").inner_text(); assert "CPU:" in tip and "Memory:" in tip and "%" in tip, tip
    shot("04-asset-chart-dark.png")
    ok("asset chart: range switcher (raw vs averaged), series toggles, hover crosshair + tooltip")
    page.goto("/theme/system?back=/"); br.close()
assert not errs, errs
print("ALL monitoring/noc browser checks passed")

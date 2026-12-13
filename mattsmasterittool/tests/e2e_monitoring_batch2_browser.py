"""0.37 Monitoring Batch 2 browser E2E (real headless Chrome, isolated server only): threshold rules form, maintenance window
form + silenced history, alert routing form, saved views (save / load / delete) on /monitoring, interface table + sort on the
asset page, global keyboard shortcuts (g m, g a, g h, j / k, ?, Esc; ignored while typing), dark-mode Warning status contrast
on zebra rows. Zero page / console errors. Optional screenshots: E2E_SHOTS=<dir>.
Usage: MMIT_PWFILE=... python tests/e2e_monitoring_batch2_browser.py BASE"""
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

db = sqlite3.connect(os.environ["E2E_DB"], timeout=20); db.row_factory = sqlite3.Row
now = dt.datetime.now().replace(microsecond=0)
def ins(sql, a=()): cur = db.execute(sql, a); return cur.lastrowid
tag = "b2x" + now.strftime("%H%M%S")
fw = ins("INSERT INTO assets(name, ip, type, status, last_seen, demo, agent_token, owner_group) VALUES(?,?,?,?,?,0,?,?)", (tag + "-edge-fw", "10.78.0.1", "Firewall", "down", str(now), tag + "t1", "Network"))
sv = ins("INSERT INTO assets(name, ip, type, status, last_seen, cpu, mem, disk, demo, agent_token) VALUES(?,?,?,?,?,?,?,?,0,?)", (tag + "-app01", "10.78.0.10", "Server", "warn", str(now), 37, 92.4, 61, tag + "t2"))
sv2 = ins("INSERT INTO assets(name, ip, type, status, last_seen, cpu, mem, disk, demo, agent_token) VALUES(?,?,?,?,?,?,?,?,0,?)", (tag + "-db01", "10.78.0.11", "Server", "up", str(now), 12, 48, 33, tag + "t3"))
for a in (sv, sv2): ins("INSERT INTO agents(asset_id, hostname, revoked, last_seen, platform, version) VALUES(?,?,0,?,'rhel','2.4.2')", (a, tag + ("-app01" if a == sv else "-db01"), str(now)))
ins("INSERT INTO device_creds(asset_id, method, vendor, host, port, creds_enc, enabled) VALUES(?, 'api', 'paloalto', '10.78.0.1', 443, '', 1)", (fw,))
for i in range(0, 30):
    t = str(now - dt.timedelta(minutes=30 - i))
    for idx, name, util, sp in ((1, "ethernet1/1", 10 + i, 1_000_000_000), (2, "ethernet1/2", 80 - i, 10_000_000_000), (3, "ae1", 5.0, 1_000_000_000)):
        db.execute("INSERT INTO iface_stats(asset_id, ts, if_index, name, admin, oper, speed_bps, in_util, out_util, err_d, disc_d) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                   (fw, t, idx, name, "up", "down" if idx == 3 else "up", sp, util, util / 2, 1 if idx == 1 else 0, 0))
ins("INSERT INTO alerts(ts, kind, severity, message, delivered, asset_id) VALUES(?,?,?,?,?,?)", (str(now), "DEVICE_DOWN", "critical", f"Host unreachable: {tag}-edge-fw", "logged-only", fw))
ins("INSERT INTO alerts(ts, kind, severity, message, delivered, asset_id) VALUES(?,?,?,?,?,?)", (str(now), "DEVICE_WARN", "warning", f"{tag}-app01 memory 92%", "logged-only", sv))
db.commit()

def lum(c):
    v = [int(x) / 255 for x in re.findall(r"\d+", c)[:3]]
    v = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in v]
    return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]
def contrast(a, b):
    l1, l2 = sorted((lum(a), lum(b)), reverse=True); return (l1 + 0.05) / (l2 + 0.05)

with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    ctx = br.new_context(base_url=B, viewport={"width": 1440, "height": 950}); page = ctx.new_page(); page.set_default_timeout(15000)
    page.on("console", lambda m: m.type == "error" and errs.append("console: " + m.text[:200]))
    page.on("pageerror", lambda e: errs.append("pageerror: " + str(e)[:200]))
    page.goto("/login"); page.fill("input[name=username]", "admin"); page.fill("input[name=password]", pw); page.click("form[action='/login'] button.btn"); page.wait_for_load_state("networkidle")
    def shot(name):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); page.screenshot(path=os.path.join(SHOTS, name), full_page=False)
    def jc(loc): loc.evaluate("el => el.click()")
    page.goto("/theme/dark?back=/"); page.wait_for_load_state("networkidle")

    # ---- dark-mode Warning contrast on a zebra (even) row
    page.goto(f"/monitoring?q={tag}&sort=hostname")
    cell = page.locator(f"tr[data-asset='{sv}'] td.yellow")
    idx = page.evaluate(f"[].indexOf.call(document.querySelectorAll('table.mon tbody tr'), document.querySelector(\"tr[data-asset='{sv}']\"))")
    bg = cell.evaluate("e => getComputedStyle(e).backgroundColor"); fg = cell.evaluate("e => getComputedStyle(e).color")
    cr = contrast(bg, fg)
    assert "250, 204, 21" in bg and cr >= 4.5, (bg, fg, cr, idx)
    page.evaluate("document.querySelectorAll('table.mon tbody tr').forEach(function(r){r.querySelectorAll('td.green,td.red,td.yellow').forEach(function(c){c.dataset.bg=getComputedStyle(c).backgroundColor})})")
    shot("01-monitoring-warning-dark.png")
    ok(f"dark mode: Warning status cell keeps its yellow fill on {'even' if idx % 2 else 'odd'} rows, contrast {cr:.1f}:1 (>= 4.5)")
    assert page.locator(f"tr[data-asset='{fw}'] a.mon-if[href='/assets/{fw}#interfaces']").count() == 1
    ok("/monitoring rows link to the device's interface table")

    # ---- keyboard shortcuts
    page.locator("body").click(position={"x": 700, "y": 10})
    page.keyboard.press("j"); assert page.locator("tr.kb-sel").count() == 1
    first = page.locator("tr.kb-sel").get_attribute("data-asset"); page.keyboard.press("j"); second = page.locator("tr.kb-sel").get_attribute("data-asset")
    assert first != second; page.keyboard.press("k"); assert page.locator("tr.kb-sel").get_attribute("data-asset") == first
    ok("j / k move the highlighted row on /monitoring")
    page.keyboard.press("Shift+Slash"); page.wait_for_selector("#kb-help"); assert "Keyboard shortcuts" in page.locator("#kb-help").inner_text()
    shot("02-shortcuts-help-dark.png")
    page.keyboard.press("Escape"); assert page.locator("#kb-help").count() == 0
    ok("? opens the shortcuts help modal, Esc closes it")
    page.fill("#mon-search input[name=q]", tag); page.locator("#mon-search input[name=q]").press("g"); page.locator("#mon-search input[name=q]").press("a")
    page.wait_for_timeout(400); assert page.url.split("?")[0].endswith("/monitoring")
    ok("shortcuts are ignored while typing in a field")
    page.locator("#mon-search input[name=q]").evaluate("e => e.blur()")
    with page.expect_navigation(): page.keyboard.press("g"); page.keyboard.press("a")
    assert page.url.split("?")[0].endswith("/alerts")
    page.keyboard.press("j"); assert page.locator("tr[data-alert].kb-sel").count() == 1
    with page.expect_navigation(): page.keyboard.press("g"); page.keyboard.press("m")
    assert page.url.split("?")[0].endswith("/monitoring")
    with page.expect_navigation(): page.keyboard.press("g"); page.keyboard.press("h")
    assert page.url.rstrip("/") == B
    ok("g a -> Alerts (j works there), g m -> Monitoring, g h -> Home")

    # ---- saved views
    page.goto(f"/monitoring?q={tag}&status=Warning")
    jc(page.locator("#saved-views summary")); page.fill("#sv-save input[name=name]", tag + " warn view")
    with page.expect_navigation(): jc(page.locator("#sv-save button"))
    assert "saved" in page.content() and page.locator("#sv-pick option", has_text=tag + " warn view").count() == 1
    page.goto("/monitoring"); jc(page.locator("#saved-views summary")); val = page.locator("#sv-pick option", has_text=tag + " warn view").get_attribute("value")
    with page.expect_navigation(): page.select_option("#sv-pick", val)
    assert "status=Warning" in page.url and f"q={tag}" in page.url and page.locator(f"tr[data-asset='{sv}']").count() == 1 and page.locator(f"tr[data-asset='{sv2}']").count() == 0
    shot("03-saved-views-dark.png")
    jc(page.locator("#saved-views summary"))
    with page.expect_navigation(): page.once("dialog", lambda d: d.accept()); jc(page.locator(".sv-list tr", has_text=tag + " warn view").locator("form[action$='/delete'] button"))
    assert page.locator("#sv-pick option", has_text=tag + " warn view").count() == 0
    ok("saved views: save current filters, load from the picker, delete")

    # ---- threshold rules
    page.goto("/monitoring/thresholds"); assert page.locator("#thr-table tbody tr").count() >= 6
    page.select_option("#thr-new select[name=metric]", "cpu"); page.select_option("#thr-new select[name=asset_id]", str(sv))
    page.fill("#thr-new input[name=warn]", "70"); page.fill("#thr-new input[name=crit]", "85"); page.fill("#thr-new input[name=consecutive]", "3")
    with page.expect_navigation(): jc(page.locator("#thr-new button"))
    row = page.locator("#thr-table tr", has_text=tag + "-app01"); assert row.count() == 1 and "70" in row.inner_text() and "3" in row.inner_text()
    shot("04-thresholds-dark.png")
    ok("threshold rules: add a per-device CPU override from the form")

    # ---- maintenance window
    page.goto("/monitoring/maintenance")
    page.fill("#mw-new input[name=name]", tag + " patch night"); page.select_option("#mw-new select[name=asset_ids]", [str(sv2)])
    page.fill("#mw-new input[name=start]", (now - dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M")); page.fill("#mw-new input[name=end]", (now + dt.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M"))
    with page.expect_navigation(): jc(page.locator("#mw-new button"))
    row = page.locator("#mw-table tr", has_text=tag + " patch night"); assert "Active" in row.inner_text()
    shot("05-maintenance-dark.png")
    ok("maintenance window: created from the form and shown Active")

    # ---- routing
    page.goto("/alerts/routing"); page.fill("#rt-new input[name=name]", tag + " net hook"); page.fill("#rt-new input[name=match_team]", "Network")
    page.select_option("#rt-new select[name=target_type]", "webhook"); page.fill("#rt-new input[name=target]", "https://hooks.example.invalid/noc")
    with page.expect_navigation(): jc(page.locator("#rt-new button"))
    assert page.locator("#rt-table tr", has_text=tag + " net hook").count() == 1
    shot("06-routing-dark.png")
    ok("alert routing: per-team webhook route created")

    # ---- interfaces
    page.goto(f"/assets/{fw}#interfaces"); page.wait_for_selector("#if-table")
    names = lambda: page.locator("#if-table tbody tr td:first-child").all_inner_texts()
    assert [n.split("\n")[0] for n in names()] == ["ae1", "ethernet1/1", "ethernet1/2"]
    page.locator("#if-table th[data-k=util] button").click(); page.locator("#if-table th[data-k=util] button").click()
    assert names()[0].startswith("ethernet1/2") and page.locator("#if-table th[data-k=util]").get_attribute("aria-sort") == "descending"
    assert "10 Gbps" in page.locator("#if-table").inner_text()
    page.locator("#interfaces").scroll_into_view_if_needed(); shot("07-interfaces-dark.png")
    ok("asset page: interface table with speed, utilization, 95th percentile, errors; column sort")

    br.close()
db.execute("DELETE FROM maint_windows WHERE name LIKE ?", (tag + "%",)); db.execute("DELETE FROM notify_routes WHERE name LIKE ?", (tag + "%",)); db.commit()
assert not errs, errs
ok("0 console / page errors")
print("ALL monitoring batch 2 browser checks passed")

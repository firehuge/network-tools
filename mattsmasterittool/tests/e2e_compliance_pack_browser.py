"""Compliance Pack browser E2E (real headless browser, isolated server only): Compliance area tab bar (the six phase 2 tabs), POA&M add + auto-feed
import + federal exports, ISO/ITIL evidence index + Verify Audit Integrity, CDRL workflow + customer portal e-signed acceptance, DR plan + test
log, access review campaign + decisions, policy acknowledgement (e-signed), QBR report + snapshot, Ctrl-K finds POA&M. Zero external requests and
zero console / page errors. Optional dark screenshots: E2E_SHOTS=<dir>. Usage: MMIT_PWFILE=... python tests/e2e_compliance_pack_browser.py BASE"""
import os, re, sys, datetime as dt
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
tag = "cpb" + dt.datetime.now().strftime("%H%M%S"); P2 = "Compliance-Pack-Pass-77!x"
adm = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers={"Accept": "text/html"})
assert "Sign out" in adm.post("/login", data={"username": "admin", "password": pw}).text
adm.post("/orgs/new", data={"name": tag + " Customer"})
oid = re.search(r'/orgs/(\d+)[^>]*>[^<]*' + tag, adm.get("/orgs").text)
CU = tag + "_cust"
adm.post("/users/save", data={"username": CU, "password": P2, "name": CU, "email": f"{CU}@e2e.local", "groups": "Customer"})
oid = int(oid.group(1)) if oid else None
if not oid:
    import sqlite3; oid = sqlite3.connect(os.environ["E2E_DB"]).execute("SELECT id FROM orgs WHERE name=?", (tag + " Customer",)).fetchone()[0]
adm.post(f"/orgs/{oid}/member", data={"username": CU, "role": "operator"})
with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    def ctx(un, p, back="/compliance/hub"):
        c = br.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark"); a = c.new_page()
        a.on("pageerror", lambda e: errs.append(f"pageerror {e}")); a.on("console", lambda m: errs.append(f"console {m.text} @ {m.location.get('url', '')} on {a.url}") if m.type == "error" else None)
        a.on("response", lambda r: errs.append(f"http {r.status} {r.url}") if r.status == 404 else None)
        a.on("request", lambda r: ext.append(r.url) if not r.url.startswith(B) and not r.url.startswith("data:") else None)
        a.goto(B + "/login"); a.fill("input[name=username]", un); a.fill("input[name=password]", p); a.click("form button"); a.wait_for_load_state()
        a.goto(f"{B}/theme/dark?back={back}"); a.wait_for_load_state("networkidle"); return a
    def shot(a, name, full=False):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); a.screenshot(path=os.path.join(SHOTS, name), full_page=full)
    def go(a, path): a.goto(B + path); a.wait_for_load_state("networkidle")
    a = ctx("admin", pw)
    TABS = ["Overview", "Findings", "Devices", "Controls", "Exceptions & POA&M", "Scans & imports"]   # Compliance phase 2: the approved 6-tab Compliance area
    labels = a.locator("nav.hubtabs a").all_inner_texts(); assert labels == TABS, labels
    assert a.locator("nav.hubtabs a.on").all_inner_texts() == ["Overview"]
    ok("Compliance: the six phase 2 tabs (Overview, Findings, Devices, Controls, Exceptions & POA&M, Scans & imports), Overview first and active")
    # POA&M (Action items) opens under Exceptions & POA&M and marks that tab
    go(a, "/compliance/poam"); assert a.locator("nav.hubtabs a").all_inner_texts() == TABS and a.locator("nav.hubtabs a.on").all_inner_texts() == ["Exceptions & POA&M"], a.locator("nav.hubtabs a.on").all_inner_texts()
    ok("/compliance/poam shows the same six tabs with Exceptions & POA&M active")
    # POA&M
    go(a, "/compliance/poam")
    if not a.is_visible("#poam-new input[name=title]"): a.click("details.card summary:has-text('Add a POA')")
    a.fill("#poam-new input[name=title]", f"{tag} Weak TLS ciphers"); a.fill("#poam-new input[name=control_ref]", "NIST 800-53 SC-8"); a.select_option("#poam-new select[name=severity]", "High")
    a.fill("#poam-new input[name=scheduled_completion]", (dt.date.today() + dt.timedelta(days=45)).isoformat()); a.fill("#poam-new textarea[name=milestones]", f"{(dt.date.today() + dt.timedelta(days=20)).isoformat()} Disable TLS 1.0")
    a.click("#poam-new button"); a.wait_for_url(re.compile(r".*/compliance/poam/\d+.*")); assert "POAM-" in a.inner_text("h1")
    go(a, "/compliance/poam")
    if a.is_visible("#feed-all"): a.click("#feed-all"); a.wait_for_load_state("networkidle"); assert "Imported" in a.inner_text(".msg")
    assert not a.is_visible("#feed-all"); assert a.locator("#poam-table tr").count() >= 2
    shot(a, "01-poam-register-dark.png")
    for x in ("export.csv", "export.xlsx"):
        r = adm.get("/compliance/poam/" + x); assert r.status_code == 200 and len(r.content) > 50, x
    ok("POA&M: add item (POAM-YYYY-NNNN), auto-feed import all (banner clears), federal CSV + XLSX export")
    # ISO + audit verify
    go(a, "/reports/iso"); assert a.locator("#iso-table tr").count() >= 20
    a.click("#iso-audit-card [data-verify-audit]"); a.wait_for_selector("#verify-out:has-text('VALID')")
    assert "chained entries verified" in a.inner_text("#verify-out")
    shot(a, "02-iso-evidence-index-dark.png")
    go(a, "/audit"); a.click("#verify-integrity"); a.wait_for_selector("#verify-out:has-text('VALID')"); shot(a, "06-audit-chain-verify-dark.png")
    ok("ISO/IEC 20000-1 + ITIL index renders; Verify Audit Integrity (on /reports/iso and /audit) reports VALID (N chained entries verified)")
    # CDRL
    go(a, "/compliance/cdrl"); a.click("details.card summary:has-text('Add a deliverable')")
    a.fill("#cdrl-new input[name=cdrl_no]", "A001"); a.fill("#cdrl-new input[name=title]", f"{tag} Monthly status report"); a.select_option("#cdrl-new select[name=org_id]", str(oid))
    a.fill("#cdrl-new input[name=due_date]", (dt.date.today() + dt.timedelta(days=10)).isoformat()); a.select_option("#cdrl-new select[name=link_url]", "/reports/qbr")
    a.fill("#cdrl-new textarea[name=internal_notes]", tag + "-internal"); a.click("#cdrl-new button"); a.wait_for_url(re.compile(r".*/compliance/cdrl/\d+.*")); cid = int(re.search(r"/cdrl/(\d+)", a.url).group(1))
    for _ in range(2): a.click("#cdrl-actions form:first-child button"); a.wait_for_load_state("networkidle")
    assert "Submitted" in a.inner_text("#cdrl-steps li.on")
    # DR
    go(a, "/compliance/dr"); a.click("details.card summary:has-text('Add a continuity plan')"); a.fill("#dr-new input[name=name]", f"{tag} Core VPN failover"); a.fill("#dr-new input[name=rto_min]", "60"); a.fill("#dr-new input[name=rpo_min]", "15")
    a.fill("#dr-new textarea[name=failover_steps]", "1. Promote standby\n2. Swing DNS"); a.click("#dr-new button"); a.wait_for_load_state("networkidle")
    row = a.locator("#dr-table details", has_text="Failover steps").last; row.locator("summary").click(); f = row.locator("form.dr-test-form")
    f.locator("input[name=actual_rto_min]").fill("45"); f.locator("input[name=actual_rpo_min]").fill("10"); f.locator("input[name=tester]").fill("admin"); f.locator("button").click(); a.wait_for_load_state("networkidle")
    assert "Test logged: Pass" in a.inner_text(".msg")
    go(a, f"/compliance/cdrl/{cid}"); shot(a, "03-cdrl-dr-dark.png")
    ok("CDRL: create, Draft -> Internal Review -> Submitted; DR plan + tabletop test auto-judged Pass against RTO/RPO")
    # customer portal acceptance
    c = ctx(CU, P2, "/portal/deliverables"); go(c, "/portal/deliverables"); assert f"{tag} Monthly status report" in c.inner_text("#portal-cdrl")
    go(c, f"/portal/deliverables/{cid}"); assert tag + "-internal" not in c.inner_text("main")
    c.fill("#portal-accept input[name=password]", P2); c.click("#portal-accept button"); c.wait_for_load_state("networkidle"); assert "Accepted" in c.inner_text(".msg")
    r = c.goto(B + "/compliance/poam"); assert r.status == 403
    ok("customer portal: sees own submitted deliverable without internal notes, e-signs acceptance; 403 on internal compliance pages")
    # access review + policies
    go(a, "/compliance/access-reviews")
    if not a.is_visible("#ar-new input[name=name]"): a.click("details.card summary:has-text('Start a campaign')")
    a.fill("#ar-new input[name=name]", f"{tag} quarterly review"); a.fill("#ar-new input[name=period]", "2026-Q4"); a.click("#ar-new button"); a.wait_for_url(re.compile(r".*/access-reviews/\d+.*"))
    assert a.locator("#ar-items .ar-flag").count() >= 1
    a.locator("#ar-items form.ar-decide").first.locator("button").click(); a.wait_for_load_state("networkidle"); assert a.locator("#ar-items .pill.green").count() >= 1
    go(a, "/compliance/policies"); f = a.locator("form.policy-ack").first
    if f.count(): f.locator("input[name=password]").fill(pw); f.locator("button").click(); a.wait_for_load_state("networkidle"); assert "acknowledged" in a.inner_text(".msg")
    go(a, a.url.replace(B, "") if False else "/compliance/access-reviews"); a.click("#ar-campaigns a"); a.wait_for_load_state("networkidle"); shot(a, "04-access-reviews-policies-dark.png")
    ok("access review: campaign flags anomalies, row decision saved; policy acknowledged with e-signature")
    # QBR
    go(a, f"/reports/qbr?org={oid}"); assert "SLA attainment" in a.inner_text("#qbr-report")
    a.click("#qbr-snap button"); a.wait_for_load_state("networkidle"); assert "Snapshot saved" in a.inner_text(".msg")
    r = adm.get(f"/reports/qbr/export.html?org={oid}"); assert r.status_code == 200 and "attachment" in r.headers.get("content-disposition", "")
    go(a, f"/reports/qbr?org={oid}"); shot(a, "05-qbr-report-dark.png")
    ok("QBR: executive report for the customer, snapshot saved, offline HTML download")
    a.keyboard.press("Control+k"); a.locator(".pal input").fill(tag + " Weak"); a.wait_for_selector(".pal li[data-rec]"); a.wait_for_timeout(400)
    assert "POAM-" in " ".join(a.locator(".pal li[data-rec]").all_inner_texts()); a.keyboard.press("Escape"); ok("Ctrl-K finds POA&M items")
    br.close()
assert not ext, ext[:5]; ok("offline: zero requests to any external host")
bad = [x for x in errs if "favicon" not in x and "status of 403" not in x]
assert not bad, bad[:5]
ok("0 console / page errors")
print("ALL COMPLIANCE PACK BROWSER PASS")

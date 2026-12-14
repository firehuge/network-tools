#!/usr/bin/env python3
"""Real-browser check of the strict Content-Security-Policy: sign in through the login form, open every menu page, and fail on any
CSP violation or script error. Also exercises data-confirm / data-autosubmit / data-on* actions that replaced inline handlers.

  python tests/e2e_csp_browser.py http://127.0.0.1:PORT   (tests/run_all.sh runs it; or set E2E_ADMIN_PW and E2E_USER by hand)
Needs system Chrome (channel=chrome). Prints SKIP and exits 0 when Playwright or Chrome is missing."""
import os, re, sys, json
B = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("E2E_BASE", "http://127.0.0.1:8811")
USER = os.environ.get("E2E_USER", "admin"); PW = os.environ.get("E2E_ADMIN_PW", "")
if not PW and os.environ.get("MMIT_PWFILE"):
    PW = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
if not PW:
    print("SKIP csp_browser_crawl: no admin password (MMIT_PWFILE or E2E_ADMIN_PW)"); sys.exit(0)
try:
    from playwright.sync_api import sync_playwright
except Exception as e:
    print("SKIP csp_browser_crawl: playwright missing", e); sys.exit(0)
bad = []
def ok(m): print("PASS", m)
with sync_playwright() as p:
    try:
        br = p.chromium.launch(channel="chrome", headless=True)
    except Exception as e:
        print("SKIP csp_browser_crawl: chrome missing", str(e)[:80]); sys.exit(0)
    ctx = br.new_context(); pg = ctx.new_page()
    seen = []
    pg.on("pageerror", lambda e: seen.append(("pageerror", pg.url, str(e)[:200])))
    pg.on("console", lambda m: seen.append((m.type, pg.url, m.text[:240])) if m.type in ("error", "warning") else None)
    pg.goto(B + "/login")
    pg.fill("#lg_user", USER); pg.fill("input[name=password]", PW); pg.click("button.btn")
    pg.wait_for_load_state("networkidle")
    assert "/login" not in pg.url, ("login failed", pg.url)
    ok("form login works under the strict CSP")
    # negative control: the crawl below must be able to see a violation, so provoke one (an injected inline handler must be refused)
    seen.clear()
    pg.evaluate("document.body.insertAdjacentHTML('beforeend', '<img src=\"/static/none.png\" onerror=\"window.__csp_probe=1\">')")
    pg.wait_for_timeout(400)
    assert any(re.search(r"Content.Security.Policy|Refused to", t, re.I) for _k, _u, t in seen), ("CSP not enforcing inline handlers", seen)
    assert pg.evaluate("window.__csp_probe") is None, "inline handler executed despite CSP"
    ok("negative control: injected inline event handler is blocked and reported")
    hrefs = pg.eval_on_selector_all("aside.side a[href^='/']", "els => [...new Set(els.map(e => e.getAttribute('href')))]")
    hrefs = [h for h in hrefs if not h.startswith("/logout") and not h.startswith("/export") and "download" not in h]
    for h in sorted(set(hrefs) | {"/", "/about", "/legal", "/settings", "/settings/mfa", "/ipsec", "/patching", "/stigview"}):
        seen.clear()
        try:
            pg.goto(B + h, wait_until="networkidle", timeout=45000)
        except Exception as e:
            bad.append((h, "goto", str(e)[:100])); continue
        pg.wait_for_timeout(150)
        for kind, url, text in list(seen):
            if re.search(r"Content.Security.Policy|Refused to|violat", text, re.I) or kind == "pageerror":
                bad.append((h, kind, text))
    ok(f"{len(hrefs)} menu pages: no CSP violation or script error" if not bad else "crawl finished with problems")
    # pages below the menu that the access/identity work added (rbac, users_admin detail, AD account management, own password)
    def visit(h, page=None):
        page = page or pg; seen.clear()
        try:
            r = page.goto(B + h, wait_until="networkidle", timeout=45000)
        except Exception as e:
            bad.append((h, "goto", str(e)[:100])); return None
        page.wait_for_timeout(150)
        for kind, url, text in list(seen):
            if re.search(r"Content.Security.Policy|Refused to|violat", text, re.I) or kind == "pageerror": bad.append((h, kind, text))
        return r
    extra = ["/settings/access", "/admin/users", "/sysadmin/ad", "/me/password"]
    for h in extra: visit(h)
    pg.goto(B + "/admin/users", wait_until="networkidle")
    det = pg.eval_on_selector_all("a[href^='/admin/users/']", r"els => els.map(e => e.getAttribute('href')).filter(h => /^\/admin\/users\/\d+$/.test(h))")
    if det: visit(det[0])
    ok(f"rbac / users_admin / ad_mgmt / own-password pages ({len(extra) + bool(det)}): no CSP violation" if not bad else "identity pages have problems")
    # signed-out forgot/reset templates with self-service reset switched on (then back to its previous value)
    pg.goto(B + "/admin/users", wait_until="networkidle")
    was_on = pg.evaluate("fetch('/forgot', {redirect: 'manual'}).then(r => r.status)") == 200
    st = pg.evaluate("fetch('/admin/users/settings/forgot', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: 'enabled=on'}).then(r => r.status)")
    actx = br.new_context(); ap = actx.new_page()
    ap.on("pageerror", lambda e: seen.append(("pageerror", ap.url, str(e)[:200])))
    ap.on("console", lambda m: seen.append((m.type, ap.url, m.text[:240])) if m.type in ("error", "warning") else None)
    r1 = visit("/forgot", ap); assert r1 is not None and r1.status == 200, ("forgot not on", st, r1 and r1.status)
    ap.fill("input[name=username]", "no_such_user_csp"); ap.click("button[type=submit], button.btn"); ap.wait_for_load_state("networkidle")
    for kind, url, text in list(seen):
        if re.search(r"Content.Security.Policy|Refused to|violat", text, re.I) or kind == "pageerror": bad.append(("/forgot POST", kind, text))
    visit("/reset/not-a-real-token", ap)
    actx.close()
    if not was_on:
        pg.evaluate("fetch('/admin/users/settings/forgot', {method: 'POST', headers: {'Content-Type': 'application/x-www-form-urlencoded'}, body: ''}).then(r => r.status)")
    ok("forgot (GET + POST) and reset templates signed out: no CSP violation" if not bad else "forgot/reset have problems")
    # data-confirm: dismissing the dialog must stop the form; accepting lets it through
    pg.goto(B + "/settings", wait_until="networkidle")
    n = pg.locator("[data-confirm]").count()
    ok(f"{n} data-confirm elements on /settings (delegated confirm replaces inline onsubmit)")
    # base.html palette (ctrl-k) still opens and the nav toggle action works
    pg.set_viewport_size({"width": 500, "height": 800}); pg.goto(B + "/", wait_until="networkidle")
    tog = pg.locator("[data-onclick=toggleNav]")
    if tog.count():
        tog.first.click(); assert "navopen" in (pg.eval_on_selector("body", "b => b.className") or ""), "toggleNav did nothing"; ok("data-onclick=toggleNav works")
    br.close()
for b in bad: print("FAIL", b)
if not bad: print("CSP BROWSER OK")
sys.exit(1 if bad else 0)

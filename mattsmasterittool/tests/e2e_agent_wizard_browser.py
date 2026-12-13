"""0.37 Add Agent wizard browser E2E (real headless Chrome, isolated server only): platform cards, live preview (no token minted),
Server URL override validation, pinned-TLS option with fingerprint, Generate -> real command + live status that flips to
'connected' when an agent enrolls, Generate another, Use an existing token, Copy with the plain-HTTP fallback, Revoke unused
tokens, offline bundle download. Zero page errors. Optional screenshots: E2E_SHOTS=<dir>.
Usage: MMIT_PWFILE=... python tests/e2e_agent_wizard_browser.py BASE"""
import os, re, sys, subprocess, tempfile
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
d = tempfile.mkdtemp(prefix="mmit-wizca-")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=mmit-e2e.lan", "-keyout", d + "/k", "-out", d + "/c"], check=True, capture_output=True)
PEM = open(d + "/c").read()
with sync_playwright() as pwr:
    chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
    br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
    ctx = br.new_context(base_url=B, viewport={"width": 1440, "height": 1000}, accept_downloads=True); page = ctx.new_page(); page.set_default_timeout(15000)
    # plain-HTTP Copy fallback: no navigator.clipboard (insecure context); record execCommand('copy')
    ctx.add_init_script("try{Object.defineProperty(navigator,'clipboard',{value:undefined,configurable:true})}catch(e){};window.__copied=[];document.execCommand=function(c){if(c==='copy'){window.__copied.push(document.activeElement&&document.activeElement.value);return true}return false};")
    page.on("console", lambda m: m.type == "error" and errs.append("console: " + m.text[:200]))
    page.on("pageerror", lambda e: errs.append("pageerror: " + str(e)[:200]))
    page.goto("/login"); page.fill("input[name=username]", "admin"); page.fill("input[name=password]", pw); page.click("form[action='/login'] button.btn"); page.wait_for_load_state("networkidle")
    def waitjs(expr, timeout=12000):   # CSP forbids unsafe-eval, so poll page.evaluate instead of wait_for_function
        import time; end = time.time() + timeout / 1000
        while time.time() < end:
            if page.evaluate(expr): return
            page.wait_for_timeout(250)
        raise AssertionError("timeout waiting for " + expr)
    def shot(name):
        if SHOTS: os.makedirs(SHOTS, exist_ok=True); page.screenshot(path=os.path.join(SHOTS, name), full_page=False)
    def theme(t): page.goto(f"/theme/{t}?back=/"); page.wait_for_load_state("networkidle")
    def ntok(): return int(page.evaluate("fetch('/monitoring/agents').then(r=>r.text()).then(t=>(t.match(/<table id=\"tokens\">[\\s\\S]*?<\\/table>/)||[''])[0].split('<tr>').length-2)"))
    # paste a CA so the pinned option is available (admin card)
    page.goto("/monitoring/agents"); page.fill("#agent-ca textarea[name=pem]", PEM); page.click("#agent-ca button:has-text('Save certificate')"); page.wait_for_load_state("networkidle")
    assert "Agent trust certificate saved" in page.content(); ok("admin pastes the certificate agents pin")
    cards = page.locator(".pcard b").all_inner_texts(); assert cards == ["API", "Linux DEB", "Linux RPM", "macOS", "Windows"], cards
    before = ntok()
    pre = page.locator("#cmds pre").first.inner_text(); assert "enr_••••••••" in pre and "curl -fsSL" in pre, pre
    page.click(".pcard[data-plat=windows]"); assert "iwr -UseBasicParsing" in page.locator("#cmds pre").first.inner_text()
    page.click(".pcard[data-plat=rhel]"); assert "curl" in page.locator("#cmds pre").first.inner_text()
    ok("platform cards in order; preview updates live (Linux -> Windows -> Linux RPM) with a placeholder token")
    page.fill("#base_override", "https://bad host"); assert page.locator("#base-err").is_visible() and page.locator("#gen").is_disabled()
    page.fill("#base_override", "https://mmit-e2e.lan:8443"); assert not page.locator("#base-err").is_visible()
    page.check("input[name=tls][value=pin]")
    pre = page.locator("#cmds pre").first.inner_text(); assert "https://mmit-e2e.lan:8443" in pre and "MMIT_CA_SHA256=" in pre and "sha256sum -c" in pre, pre
    assert page.locator("#ca-fp").count() == 1
    assert ntok() == before; ok("override validated; pinned TLS preview shows the fingerprint and the SHA-256-verified bootstrap; still no token minted")
    for t, name in (("dark", "01-agents-wizard-dark.png"), ("light", "02-agents-wizard-light.png")):
        theme(t); page.goto("/monitoring/agents"); page.click(".pcard[data-plat=rhel]"); page.fill("#base_override", "https://mmit-e2e.lan:8443"); page.check("input[name=tls][value=pin]")
        assert page.locator("html").get_attribute("data-theme") == t; shot(name)
    ok("wizard renders in dark and light themes")
    page.click("#gen"); page.wait_for_selector("#again:visible")
    cmd = page.locator("#cmds pre").first.inner_text(); m = re.search(r"MMIT_TOKEN=(enr_[\w-]+)", cmd); assert m, cmd[cmd.find("MMIT_TOKEN"):][:80]; tok = m.group(1)
    assert ntok() == before + 1 and page.locator("#live").is_visible() and "Waiting for agent" in page.locator("#live-title").inner_text()
    ok("Generate mints exactly one token, shows the real command in place and a live 'Waiting for agent…' panel")
    page.locator("#cmds [data-copy]").first.click(); waitjs("window.__copied.length>0")
    assert page.evaluate("window.__copied[0]").startswith("f=$(mktemp)") and "Copied" in page.locator("#cmds [data-copy]").first.inner_text()
    ok("Copy works without navigator.clipboard (textarea + execCommand fallback) and confirms")
    r = ctx.request.post("/api/agent/enroll", data={"token": tok, "hostname": "rocky9-e2e", "platform": "rhel", "os": "Rocky Linux 9.9", "version": "2.4.2"})
    assert r.status == 200, r.text()
    waitjs("document.getElementById('live-title').textContent.indexOf('connected')>=0")
    title = page.locator("#live-title").inner_text(); assert "rocky9-e2e connected — agent 2.4.2" in title, title
    assert page.locator("#live-list a[href^='/assets/']").count() == 1
    assert page.evaluate("document.querySelector('#live .spin').style.display") == "none"
    shot("03-agents-connected-light.png"); theme("dark"); ok("live panel flips to '✅ rocky9-e2e connected — agent 2.4.2' with a CMDB link and stops polling")
    page.goto("/monitoring/agents"); page.click(".pcard[data-plat=rhel]"); page.fill("#base_override", "https://mmit-e2e.lan:8443"); page.check("input[name=tls][value=pin]")
    page.fill("input[name=max_uses]", "3") if page.locator("input[name=max_uses]").is_visible() else (page.click("#tok-adv summary"), page.fill("input[name=max_uses]", "3"))
    page.click("#gen"); page.wait_for_selector("#again:visible"); tok3 = re.search(r"MMIT_TOKEN=(enr_[\w-]+)", page.locator("#cmds pre").first.inner_text()).group(1)
    ctx.request.post("/api/agent/enroll", data={"token": tok3, "hostname": "web-a", "platform": "ubuntu", "version": "2.4.2"})
    waitjs("document.getElementById('live-title').textContent.indexOf('1 of 3 enrolled')>=0")
    shot("04-agents-connected-dark.png"); ok("multi-use token: '1 of 3 enrolled' with the connected host")
    page.click("#again"); assert page.locator("#gen").is_visible() and "enr_••••••••" in page.locator("#cmds pre").first.inner_text(); ok("Generate another resets to the preview")
    page.click(".tabs a[data-tab=existing]"); page.fill("#existing_token", tok3); page.click("#check-token")
    waitjs("document.getElementById('tok-status').textContent.indexOf('active')>=0"); assert tok3 in page.locator("#cmds pre").first.inner_text()
    page.click("#gen"); waitjs("document.getElementById('live-title').textContent.indexOf('1 of 3')>=0")
    ok("Use an existing token: validated, command rebuilt with it, live status follows that token")
    page.goto("/monitoring/agents"); page.click("#gen"); page.wait_for_selector("#again:visible"); page.goto("/monitoring/agents")
    assert page.locator("#unused-banner").count() == 1
    page.once("dialog", lambda dlg: dlg.accept()); page.click("#revoke-unused"); page.wait_for_load_state("networkidle")
    assert "unused enrollment token" in page.content() and page.locator("#unused-banner").count() == 0; ok("Revoke unused tokens banner + one-click revoke")
    with page.expect_download() as dl: page.click("#bundle-linux")
    assert dl.value.suggested_filename == "mmit-agent-linux.tar.gz"; ok("offline Linux bundle downloads")
    page.goto("/monitoring/agents"); page.fill("#agent-ca textarea[name=pem]", ""); page.click("#agent-ca button[name=clear]"); page.wait_for_load_state("networkidle")
    br.close()
assert not errs, errs
print("ALL agent wizard browser checks passed")

"""One-minute Compliance test for an ISSO (real headless browser, own throwaway server and database).

Logs in as an ISSO, then answers "Is control X met on host Y, and show the proof?" by clicking only visible plain-English
labels, starting from the ISSO landing page. Login is setup and is not counted. Asserts:
  - the ISSO landing page (Home) is the calm ISSO Home: a Compliance snapshot whose failing / needs-review counts
    agree with the Overview status cards (cstatus), the standard operations dashboard hidden, and Compliance visible in the
    left menu without opening a section;
  - at most 3 clicks (was 4 before the ISSO Home and menu cleanup), each logged with its step number and exact label;
  - the control status for control X on host Y and the proof behind it are both visible on screen at the end;
  - no internal id (B-<n>, E-<n>, RS-<n>) in the visible text of any visited page, and every clicked label is plain English.
Self-contained: seeds a clean temp DB (customer, ISSO user, host edge-fw-01 at 192.0.2.10, STIG results V-230296 failing and
V-230369 passing, each with a stored evidence file), starts MMIT on a free localhost port and always stops it in finally.
Follows the browser-suite convention: tests.isolation guard, tests.e2e_skip.skip when Playwright is missing,
E2E_PLAYWRIGHT_SITE for a Playwright installed elsewhere, system Chrome/Chromium when present.
Screenshots: numbered PNGs in MMIT_SHOTS_DIR when set; otherwise in the temp dir, deleted with it (normal runs leave nothing).
Usage: PYTHONPATH=. python tests/e2e_isso_one_minute.py   (a base URL argument, as tests/run_all.sh passes, is ignored)
"""
import os, re, sys, time, socket, shutil, tempfile, subprocess
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

HOST, HOST_IP, CTRL_X, CTRL_PASS = "edge-fw-01", "192.0.2.10", "V-230296", "V-230369"
PROOF_TEXT = "PermitRootLogin yes"          # the collected evidence behind the failing result
MAX_CLICKS = 3
ISSO, ISSO_PW = "isso_one_minute", "Isso-One-Minute-77!x"
ID_RX = re.compile(r"\b(?:B|E|RS)-\d+\b")
SHOTS = os.environ.get("MMIT_SHOTS_DIR", "")
N = 0
def ok(m):
    global N; N += 1; print("PASS", m)

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

def seed():
    """Runs in a child process so the app binds to the throwaway DB."""
    from fastapi.testclient import TestClient
    from app.main import app
    from app.db import ex, hashpw, now
    from app.compliance import linux_evidence as le
    with TestClient(app):
        O = ex("INSERT INTO orgs(name,ts) VALUES(?,?)", ("Example Customer", now()))
        ex("INSERT INTO users(username,pw_hash,name,email,groups,platform_admin) VALUES(?,?,?,?,?,?)", (ISSO, hashpw(ISSO_PW), "ISSO One", f"{ISSO}@e2e.invalid", "ISSO", 0))
        ex("INSERT INTO org_members(username,org_id,role) VALUES(?,?,?)", (ISSO, O, "isso"))
        A = ex("INSERT INTO assets(name,type,vendor,org_id,ip) VALUES(?,?,?,?,?)", (HOST, "Firewall", "Linux", O, HOST_IP))
        meta = lambda ids, title: {"ctrl_ids": ids, "title": title, "severity": "Medium"}
        le.store_result(A, None, "sshd_permit_root", "P-1", "auto", "fail", "PermitRootLogin yes found in the SSH server configuration",
                        {"cfg": (0, "# /etc/ssh/sshd_config collected from " + HOST_IP + "\nPermitRootLogin yes\n", "cat /etc/ssh/sshd_config")}, meta([CTRL_X], "Root SSH login"))
        le.store_result(A, None, "pass_min_len", "P-1", "auto", "pass", "15 >= 15",
                        {"defs": (0, "PASS_MIN_LEN 15\n", "grep PASS_MIN_LEN /etc/login.defs")}, meta([CTRL_PASS], "Password length"))

def main():
    T = tempfile.mkdtemp(prefix="mmit-isso-1min-", dir=os.environ.get("TMPDIR") or None)
    env = dict(os.environ, ITOPS_DB=T + "/itops.db", E2E_DB=T + "/itops.db", MMIT_TEST_DIR=T, MMIT_E2E="1", MMIT_REQUIRE_ISOLATED="1",
               ITOPS_POLLER="0", ITOPS_SYSLOG_PORT="0", ITOPS_SYSLOG_TLS_PORT="0", ITOPS_NETFLOW_PORT="0", ITOPS_SFLOW_PORT="0",
               PYTHONPATH=ROOT + os.pathsep + os.environ.get("PYTHONPATH", ""))
    srv, log = None, None
    try:
        os.environ.update({k: env[k] for k in ("ITOPS_DB", "E2E_DB", "MMIT_TEST_DIR", "MMIT_E2E")})
        from tests.isolation import require_isolated; require_isolated()
        from tests.e2e_skip import skip
        if os.environ.get("E2E_PLAYWRIGHT_SITE"): sys.path.append(os.environ["E2E_PLAYWRIGHT_SITE"])
        try:
            from playwright.sync_api import sync_playwright
        except Exception:
            skip("playwright not installed (pip install playwright)")
        r = subprocess.run([sys.executable, __file__, "--seed"], env=env, capture_output=True, text=True, timeout=300)
        assert r.returncode == 0, "seed failed: " + (r.stderr or r.stdout)[-1500:]
        ok("seeded a clean throwaway database: customer, ISSO user, host " + HOST + ", controls " + CTRL_X + " (failing) and " + CTRL_PASS + " (passing) with stored evidence")
        port = free_port(); B = f"http://127.0.0.1:{port}"
        log = open(T + "/server.log", "w")
        srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)], cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
        import httpx
        for _ in range(120):
            if srv.poll() is not None: raise AssertionError("test server exited: " + open(T + "/server.log").read()[-1500:])
            try:
                if httpx.get(B + "/login", timeout=2).status_code == 200: break
            except Exception: pass
            time.sleep(0.5)
        else: raise AssertionError("test server did not start")
        ok(f"MMIT started on a free localhost port ({port})")
        shots = SHOTS or os.path.join(T, "shots"); os.makedirs(shots, exist_ok=True)
        step = [0]
        def shot(pg, name):
            step[0] += 1; pg.screenshot(path=os.path.join(shots, f"{step[0]:02d}-{name}.png"), full_page=True)
        leaks = []
        def check_ids(pg, where):
            found = sorted(set(ID_RX.findall(pg.inner_text("body"))))
            if found: leaks.append((where, found))
        clicks = []
        def click(pg, label, loc):
            assert loc.count() >= 1, f"no visible element labelled {label!r} on {pg.url}"
            el = loc.first; assert el.is_visible(), f"{label!r} is not visible on {pg.url}"
            text = " ".join(el.inner_text().split())
            assert not ID_RX.search(text), f"label {text!r} shows an internal id"
            el.click(); pg.wait_for_load_state("networkidle")
            clicks.append(text); print(f"CLICK {len(clicks)}: {text!r}  -> {pg.url.replace(B, '')}")
            check_ids(pg, f"after click {len(clicks)}")
            shot(pg, "click-" + re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:40])
        with sync_playwright() as pwr:
            chrome = os.environ.get("E2E_CHROME") or next((x for x in ("/usr/bin/google-chrome", "/usr/bin/chromium") if os.path.exists(x)), "")
            br = pwr.chromium.launch(headless=True, executable_path=chrome, args=["--no-sandbox"]) if chrome else pwr.firefox.launch(headless=True)
            pg = br.new_page(viewport={"width": 1440, "height": 1000})
            errs = []; pg.on("pageerror", lambda e: errs.append(str(e)))
            # ---- setup: log in as the ISSO (not counted)
            pg.goto(B + "/login"); pg.fill("input[name=username]", ISSO); pg.fill("input[name=password]", ISSO_PW); pg.click("form button[type=submit], form button"); pg.wait_for_load_state("networkidle")
            assert "Sign out" in pg.content() or pg.locator("a[href='/logout'], form[action='/logout']").count(), "ISSO login failed"
            landing = pg.url.replace(B, "")
            check_ids(pg, "landing"); shot(pg, "isso-landing-after-login")
            menu = pg.eval_on_selector_all("nav a, aside a", "els => els.filter(e => e.checkVisibility()).map(e => e.innerText.trim()).filter(Boolean)")
            heads = pg.eval_on_selector_all("nav summary, aside summary", "els => els.filter(e => e.checkVisibility()).map(e => e.textContent.trim())")
            print(f"LANDING {landing}: visible menu links {menu}; visible menu sections {heads}")
            ok(f"logged in as the ISSO (setup, not counted); landing page {landing}")
            vis = lambda sel: pg.locator(sel).locator("visible=true")
            # ---- ISSO Home: clean, compliance-first, live cstatus numbers
            home = pg.inner_text("main")
            snap = pg.locator("#isso-snapshot")
            assert snap.count() and snap.first.is_visible(), "ISSO Home has no Compliance snapshot"
            assert "Compliance snapshot" in home
            for lab in ("Compliance", "Evidence & Reports", "Exceptions & POA&M", "Failing devices"):
                l = snap.locator("#isso-links a").filter(has_text=re.compile(r"^\s*" + re.escape(lab) + r"\s*$"))
                assert l.count() and l.first.is_visible(), f"ISSO Home link {lab!r} missing"
            for noisy in ("#health-strip", "#getting-started", "details:has(summary:has-text('Show all metrics'))"):
                assert pg.locator("main " + noisy).locator("visible=true").count() == 0, f"ISSO Home still shows {noisy}"
            for noisy in ("Needs attention", "Next changes", "Latest alerts", "Pending patches", "Unhealthy devices", "Start here"):
                assert noisy not in home, f"ISSO Home still shows {noisy!r}"
            hm = {k.lower().capitalize(): int(n) for k, n in re.findall(r"(Failing controls|Needs review)\s*\n\s*(\d+)", home, re.I)}
            assert "Failing controls" in hm and "Needs review" in hm, f"snapshot counts not found: {home[:600]!r}"
            home_fail, home_review = hm["Failing controls"], hm["Needs review"]
            assert vis("aside a[href='/compliance/hub'], nav a[href='/compliance/hub']").count(), "Compliance is not visible in the left menu on the ISSO Home"
            ok(f"ISSO Home is clean: Compliance snapshot (Failing controls {home_fail}, Needs review {home_review}), no operations widgets, Compliance visible in the left menu")
            # ---- the timed path: visible plain-English labels only
            if vis("aside a[href='/compliance/hub'], nav a[href='/compliance/hub']").count():
                click(pg, "Compliance", vis("aside a[href='/compliance/hub'], nav a[href='/compliance/hub']").filter(has_text="Compliance"))
            else:
                sec = vis("aside summary, nav summary").filter(has_text=re.compile(r"^\s*Security & Compliance\s*$", re.I))
                click(pg, "Security & Compliance", sec)
                click(pg, "Compliance", vis("aside a[href='/compliance/hub'], nav a[href='/compliance/hub']").filter(has_text="Compliance"))
            # Admin ruling (pre-0.42): the Overview's counts must agree with the status cards (cstatus), evidence included
            ov = pg.content()
            pills = {k: int(n) for k, n in re.findall(r">(Exception|Fail|Needs review|Pass|N/A): (\d+)</a>", ov)}
            m = re.search(r'Failing checks</span><span class="kn">(\d+)</span>', ov)
            assert pills and m, "Overview status cards or Failing checks card not found"
            ov_fail = int(m.group(1))
            assert ov_fail == pills.get("Fail", 0), f"Overview Failing checks {ov_fail} disagrees with the status card Fail: {pills.get('Fail')}"
            m = re.search(r'Needs review</span><span class="kn">(\d+)</span>', ov)
            assert m and int(m.group(1)) == pills.get("Needs review", 0), f"Overview Needs review disagrees with the status card: {pills}"
            assert "No checks have been recorded yet" not in pg.inner_text("body"), "Overview says no checks although the status cards show results"
            assert pills.get("Fail", 0) >= 1, f"seeded evidence-backed Fail not shown on the status cards: {pills}"
            ok(f"Overview agrees with the status cards: Failing checks {ov_fail} = Fail: {pills.get('Fail')}; no 'No checks have been recorded yet'")
            assert home_fail == pills.get("Fail", 0) and home_review == pills.get("Needs review", 0), \
                f"ISSO Home snapshot (Failing controls {home_fail}, Needs review {home_review}) disagrees with the Overview status cards {pills}"
            ok(f"ISSO Home snapshot agrees with the Overview status cards: Failing controls {home_fail} = Fail: {pills.get('Fail')}, Needs review {home_review}")
            click(pg, "Devices", pg.locator("nav.hubtabs a").filter(has_text=re.compile(r"^\s*Devices\s*$")))
            assert len(re.findall(r"Compliance for each device, worst first", pg.inner_text("main"))) == 1, "Devices tab shows its description line more than once"
            ok("Devices tab shows its description line once")
            click(pg, HOST, pg.locator("main a").filter(has_text=re.compile(r"^\s*" + re.escape(HOST) + r"\s*$")))
            # status and proof must be visible without more clicks; if the passing/other rows are folded, that would cost a click (counted)
            row = pg.locator("#compliance tr", has_text=CTRL_X)
            if not (row.count() and row.first.is_visible()):
                fold = pg.locator("#cmp-rest > summary")
                if fold.count() and fold.first.is_visible(): click(pg, "Everything else", fold)
            shot(pg, "final-status-and-proof")
            crumbs = " ".join(pg.locator("nav.crumbs").inner_text().split()) if pg.locator("nav.crumbs").count() else ""
            assert HOST in crumbs and not re.search(r"#\d+", crumbs) and crumbs.count("Assets") <= 2, f"device breadcrumb is not plain: {crumbs!r}"
            ok(f"device breadcrumb names the device: {crumbs!r}")
            body = pg.inner_text("body")
            assert len(clicks) <= MAX_CLICKS, f"{len(clicks)} clicks, more than {MAX_CLICKS}: {clicks}"
            ok(f"answered in {len(clicks)} click(s) (limit {MAX_CLICKS}): " + " -> ".join(repr(c) for c in clicks))
            assert row.count() and row.first.is_visible(), f"control {CTRL_X} row is not visible on {pg.url}"
            cells = [" ".join(c.split()) for c in row.first.locator("td").all_inner_texts()]
            assert HOST in pg.inner_text("main"), f"host {HOST} not named on the page"
            status = cells[3] if len(cells) > 3 else ""
            assert re.search(r"\b(Pass|Fail|Exception|Needs review|N/A)\b", status), f"no control status shown for {CTRL_X}: {cells}"
            ok(f"control status visible: {CTRL_X} on {HOST} = {status!r}")
            rtext = " ".join(row.first.inner_text().split())
            proof_ok = PROOF_TEXT in rtext or (pg.locator("#compliance").get_by_text(PROOF_TEXT).count() and pg.locator("#compliance").get_by_text(PROOF_TEXT).first.is_visible())
            assert proof_ok, f"proof for {CTRL_X} (evidence text {PROOF_TEXT!r}) is not visible on screen; row reads {rtext!r}"
            ok(f"proof visible: the collected evidence behind {CTRL_X} ({PROOF_TEXT!r}) is rendered on screen")
            check_ids(pg, "final")
            assert not leaks, f"internal ids visible: {leaks}"
            ok("no internal ids (B-n, E-n, RS-n) visible on any visited page; every clicked label is plain English")
            assert not errs, errs[:3]
            br.close()
        print("ALL ISSO ONE-MINUTE PASS")
    finally:
        if srv and srv.poll() is None:
            srv.terminate()
            try: srv.wait(timeout=15)
            except Exception: srv.kill(); srv.wait()
        if log: log.close()
        shutil.rmtree(T, ignore_errors=True)

if __name__ == "__main__":
    if "--seed" in sys.argv: seed()
    else: main()

"""Screenshots 46-50: ISSO dashboard, finding lifecycle, ticket linked findings, remediation change, CIS import preview (synthetic PDF only)."""
import re, os, sys, asyncio, sqlite3, httpx
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from playwright.async_api import async_playwright
pw = re.search(r"password: (\S+)", open("/tmp/p3/initial_admin_password.txt").read()).group(1); B = os.environ.get("BASE", "http://127.0.0.1:8811")
db = sqlite3.connect(os.environ.get("E2E_DB", "/tmp/p3/itops.db"))
fa = db.execute("SELECT id FROM findings WHERE ref LIKE 'E2E-WEAKCERT-%' ORDER BY id DESC").fetchone()[0]
tk = db.execute("SELECT ticket_id FROM ticket_findings WHERE finding_id=?", (fa,)).fetchone()[0]; ch = db.execute("SELECT change_id FROM change_findings WHERE finding_id=?", (fa,)).fetchone()[0]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); from cis_synth import pdf
c = httpx.Client(base_url=B, follow_redirects=True, timeout=120); c.post("/login", data={"username": "admin", "password": pw})
tok = re.search(r"/cis/stage/([0-9a-f]{16})", str(c.post("/cis/upload", files={"file": ("synthetic-firewall.pdf", pdf())}).url)).group(1)
P = [("46_isso_dashboard", "/isso"), ("47_finding_lifecycle", f"/findings/{fa}"), ("48_ticket_linked_findings", f"/tickets/{tk}#findings"), ("49_remediation_change", f"/changes/{ch}"), ("50_cis_import_preview", f"/cis/stage/{tok}")]
async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"]); pg = await (await b.new_context(viewport={"width": 1440, "height": 950})).new_page()
        await pg.goto(B + "/login"); await pg.fill("input[name=username]", "admin"); await pg.fill("input[name=password]", pw); await pg.click("form button"); await pg.wait_for_load_state()
        for n, url in P:
            await pg.goto(B + url); await pg.wait_for_load_state("networkidle")
            if n.startswith("50"): await pg.locator("details summary").first.click()
            await pg.screenshot(path=f"docs/screenshots/{n}.png", full_page=True); print("shot", n)
        await b.close()
asyncio.run(main()); c.post(f"/cis/stage/{tok}", data={"discard": "1"})

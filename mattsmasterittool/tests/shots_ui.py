"""UI screenshots (light + dark) of key pages → docs/screenshots/ui_*.png. Usage: BASE=... python tests/shots_ui.py [names...]"""
import re, os, sys, asyncio
from playwright.async_api import async_playwright
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE", "/tmp/p3/initial_admin_password.txt")).read()).group(1); B = os.environ.get("BASE", "http://127.0.0.1:8811")
P = [("dashboard", "/"), ("tickets", "/tickets"), ("ticket", "/tickets/1"), ("cmdb", "/assets"), ("monitoring", "/monitoring"), ("findings", "/findings"), ("compliance", "/compliance"),
     ("changes", "/changes"), ("reports", "/reports"), ("catalog", "/catalog"), ("dcim", "/dcim"), ("rack", "/dcim/racks/" + os.environ.get("SHOT_RACK", "1")), ("trace", "/dcim/cables" + os.environ.get("SHOT_TRACE", "")), ("dcim_reports", "/dcim/reports"),
     ("topology", "/topology"), ("time", "/settings/time"), ("health", "/health"), ("login", "/login")]
only = set(sys.argv[1:])
async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        for theme in ("light", "dark"):
            ctx = await b.new_context(viewport={"width": 1440, "height": 1000}); pg = await ctx.new_page()
            await pg.goto(B + "/login"); await pg.fill("input[name=username]", "admin"); await pg.fill("input[name=password]", pw); await pg.click("form button"); await pg.wait_for_load_state()
            await pg.goto(B + f"/theme/{theme}?back=/")
            for n, url in P:
                if only and n not in only: continue
                r = await pg.goto(B + url); await pg.wait_for_load_state("networkidle")
                if r.status != 200: print("skip", n, r.status); continue
                await pg.screenshot(path=f"docs/screenshots/ui_{n}_{theme}.png", full_page=False); print("shot", n, theme)
            await ctx.close()
        await b.close()
asyncio.run(main())

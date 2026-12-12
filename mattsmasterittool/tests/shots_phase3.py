import re, asyncio, httpx
from playwright.async_api import async_playwright
pw = re.search(r"password: (\S+)", open("/tmp/p3/initial_admin_password.txt").read()).group(1); B = __import__("os").environ.get("BASE", "http://127.0.0.1:8811")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); c.post("/login", data={"username": "admin", "password": pw})
first = lambda url, rx: (re.findall(rx, c.get(url).text) or [None])[0]
job = first("/scans", r'href="/scans/jobs/(\d+)"'); fnd = first("/findings", r'href="/findings/(\d+)"')
fid = first("/library", r'href="/library/(\d+)"'); ck = re.search(r"/checklist/(\d+)/(\d+)", c.get("/frameworks").text + c.get("/library/3").text + c.get("/assets/1").text)
tk = first("/tickets", r'href="/tickets/(\d+)"'); ch = max(map(int, re.findall(r'href="/changes/(\d+)"', c.get("/changes").text)))
cat = c.get("/catalog").text; fw = re.search(r'id="item(\d+)".{0,400}Firewall Rule Request', cat, re.S).group(1); acc = re.search(r'id="item(\d+)".{0,400}Account / Access', cat, re.S).group(1); lb = re.search(r'id="item(\d+)".{0,400}Load Balancer VIP', cat, re.S).group(1)
P = [("30_scans", "/scans"), ("31_scan_job_progress", f"/scans/jobs/{job}"), ("32_findings", "/findings"), ("33_finding_detail", f"/findings/{fnd}"),
     ("34_control_library", "/library"), ("35_framework_controls", f"/library/{fid}"), ("36_compliance_rollups", "/frameworks"),
     ("37_checklist", f"/checklist/{ck.group(1)}/{ck.group(2)}" if ck else "/frameworks"), ("38_snmp_vendor_library", "/monitoring/library?vendor=fortigate"),
     ("39_ticket_notes", f"/tickets/{tk}"), ("40_change_affected_assets", f"/changes/{ch}"), ("41_store_firewall_rows", f"/catalog?open={fw}"),
     ("42_store_lb_public", f"/catalog?open={lb}"), ("43_store_access_app_role", f"/catalog?open={acc}"), ("44_store_form_builder", f"/catalog/admin/{fw}"), ("45_vault", "/vault")]
async def main():
    async with async_playwright() as p:
        b = await p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
        ctx = await b.new_context(viewport={"width": 1440, "height": 950}); pg = await ctx.new_page()
        await pg.goto(B + "/login"); await pg.fill("input[name=username]", "admin"); await pg.fill("input[name=password]", pw); await pg.click("form button"); await pg.wait_for_load_state()
        for n, url in P:
            await pg.goto(B + url); await pg.wait_for_load_state("networkidle")
            if n == "41_store_firewall_rows":
                f = pg.locator(f"#item{fw} form"); await f.locator("select[name=environment]").select_option(index=1)
                await f.locator("[name=rows__rules__0__src]").fill("10.30.0.0/24"); await f.locator("[name=rows__rules__0__dst]").fill("10.10.2.21"); await f.locator("[name=rows__rules__0__ports]").fill("tcp/443")
                await f.locator("button:has-text('Duplicate last')").click(); await f.locator("[name=rows__rules__1__ports]").fill("udp/53")
                await f.locator("button:has-text('Add another')").click()
            if n == "42_store_lb_public": await pg.locator(f"#item{lb} form select[name=exposure]").select_option("Public (Internet-facing)")
            if n == "43_store_access_app_role":
                s = pg.locator(f"#item{acc} form select[name=system]"); await s.select_option("app:VMware vCenter")
            await pg.screenshot(path=f"docs/screenshots/{n}.png", full_page=True); print("shot", n, url)
        await b.close()
asyncio.run(main())

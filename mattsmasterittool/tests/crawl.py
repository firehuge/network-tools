import re, httpx, sys, glob
pwf = sys.argv[2]; B = sys.argv[1]
pw = re.search(r"password: (\S+)", open(pwf).read()).group(1)
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
r = c.post("/login", data={"username": "admin", "password": pw}); assert "Sign out" in r.text
pages = ["/", "/assets", "/assets/1", "/assets/3", "/monitoring", "/vulns", "/reports", "/settings", "/ipam", "/ipam/1", "/certs", "/certs/1", "/cloud", "/finance", "/projects", "/projects/1",
         "/scans", "/ports", "/jobs", "/circuits", "/circuits/1", "/vendors", "/cases/new?asset_id=1", "/monitoring/agents", "/monitoring/snmp", "/monitoring/add", "/monitoring/add?vendor=paloalto",
         "/monitoring/add?vendor=fortinet&method=ssh", "/monitoring/add?vendor=cisco&method=snmp", "/login", "/catalog", "/tickets", "/changes", "/calendar", "/compliance", "/compliance/workspace", "/compliance/coverage", "/scans", "/findings", "/vault", "/library", "/frameworks", "/monitoring/library", "/monitoring/library?vendor=fortigate", "/catalog/admin", "/catalog/admin/1", "/catalog?open=1", "/tickets/1", "/changes/1", "/isso"]
pages += ["/netcfg/exports", "/netcfg/destinations"]   # 0.33.0 config backup export
pages += ["/reports/view/" + n for n in re.findall(r'/reports/view/(\w+)"', c.get("/reports").text)]
# was a hard-coded "/changes/43": that id only existed if earlier suites created exactly that many changes. Crawl real ones.
pages += [f"/changes/{i}" for i in sorted(set(re.findall(r'href="/changes/(\d+)"', c.get("/changes").text)), key=int)[-2:]]
pages += [f"/library/{i}" for i in re.findall(r'href="/library/(\d+)"', c.get("/library").text)[:2]]
# checklist links only when frameworks exist on this DB
pages += [h for h in re.findall(r'href="(/checklist/\d+/\d+)"', c.get("/frameworks").text)[:2]]
pages += [f"/ports/{i}" for i in re.findall(r'href="/ports/(\d+)"', c.get("/ports").text)[:2]]
bad = 0
for p in pages:
    r = c.get(p)
    if r.status_code != 200: bad += 1; print("FAIL", r.status_code, p, r.text[:200])
print(len(pages), "pages,", bad, "failures")

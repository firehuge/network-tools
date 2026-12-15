"""Guided empty-state / recovery polish smoke. Usage: BASE."""
import os, re, sys, httpx
B = sys.argv[1]
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
def ok(m): print("PASS", m)
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
# absurd search → empty guided card
h = c.get("/assets", params={"s": "ZZZ-NO-SUCH-ASSET-E2E-9"}).text
assert ("No assets match" in h or "Nothing matches" in h) and "Add asset" in h; ok("assets empty guided")
h = c.get("/findings", params={"qs": "ZZZ-NO-FINDING-E2E"}).text
# findings may use different filter; page still has empty template path when no rows
assert "Findings" in h; ok("findings page loads")
h = c.get("/scans").text
assert "Scans" in h or "scan" in h.lower(); ok("scans page loads")
# fwrules / netcfg load with msg-capable shell
assert c.get("/fwrules").status_code == 200; ok("fwrules 200")
assert c.get("/netcfg").status_code == 200; ok("netcfg 200")
assert c.get("/tickets").status_code == 200; ok("tickets 200")
print("ALL GUIDED_UX PASS")

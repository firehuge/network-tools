"""Nightly vulnerability scan is off by default; Enable toggle turns it on and survives restart."""
import os, re, sys, sqlite3, httpx
from tests.isolation import require_isolated; require_isolated()

B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1)
DB = os.environ.get("E2E_DB", os.environ["ITOPS_DB"])
db = sqlite3.connect(DB, timeout=10); db.row_factory = sqlite3.Row
ok = lambda m: print("PASS", m)

c = httpx.Client(base_url=B, follow_redirects=True, timeout=60, headers={"Origin": B})
assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text

h = c.get("/scans").text
assert "Weekly discovery" in h
assert "Nightly vulnerability scan" in h
assert "Weekly compliance" in h
assert "Off by default. Turn on to scan all assets every night at 01:00." in h
ok("scans page lists builtin policies and nightly opt-in copy")

nightly = db.execute("SELECT * FROM scan_policies WHERE builtin=1 AND types='vuln' AND schedule='daily'").fetchone()
assert nightly, "missing builtin nightly vuln policy"
assert int(nightly["enabled"] or 0) == 0
assert not nightly["next_run"]
ok("fresh/isolated DB: nightly policy is disabled with next_run NULL")

# Weekly builtins stay on
for typ, dow, at in (("discovery", 6, "02:00"), ("compliance,cert", 5, "03:00")):
    row = db.execute("SELECT * FROM scan_policies WHERE builtin=1 AND types=?", (typ,)).fetchone()
    assert row and int(row["enabled"] or 0) == 0 and row["next_run"] in (None, "")
    assert int(row["dow"]) == dow and row["at_time"] == at
ok("weekly discovery and weekly compliance+certs are seeded OFF (opt-in)")

# Enable button is on the nightly row (Disable is for the weekly ones)
# Fetch the policy page too — same helper text + enabled checkbox (unchecked)
ph = c.get(f"/scans/policies/{nightly['id']}").text
assert "Off by default. Turn on to scan all assets every night at 01:00." in ph
assert 'name="enabled"' in ph
ok("policy edit page reuses the enabled checkbox and opt-in copy")

r = c.post(f"/scans/policies/{nightly['id']}/toggle")
assert r.status_code == 200
assert "Policy updated" in r.text or "Nightly vulnerability" in r.text
row = db.execute("SELECT * FROM scan_policies WHERE id=?", (nightly["id"],)).fetchone()
assert int(row["enabled"] or 0) == 1, row
assert row["next_run"], "toggle must set next_run so the scheduler will pick it up"
h2 = c.get("/scans").text
assert ">Disable<" in h2
ok("Enable toggle turns the nightly policy on and schedules next_run")

# Restart: re-run the one-time migration against the live isolated DB.
from app import scanner
scanner.migrate_nightly_vuln_opt_in()
row = db.execute("SELECT * FROM scan_policies WHERE id=?", (nightly["id"],)).fetchone()
assert int(row["enabled"] or 0) == 1
assert row["next_run"]
ok("re-enabled nightly policy survives migrate/restart")

# A user-created daily policy is not disabled if we somehow re-ran without the flag
# (covered more thoroughly in the unit test). Here just confirm one can be created
# and stays enabled after migrate (flag already set).
c.post("/scans/policies", data={
    "name": "e2e daily vuln",
    "schedule": "daily",
    "at_time": "05:00",
    "dow": "0",
    "enabled": "1",
    "types": ["vuln"],
})
uid = db.execute("SELECT id, enabled, next_run, builtin, who FROM scan_policies WHERE name='e2e daily vuln'").fetchone()
assert uid and int(uid["builtin"] or 0) == 0 and int(uid["enabled"] or 0) == 1
scanner.migrate_nightly_vuln_opt_in()
uid2 = db.execute("SELECT enabled, next_run FROM scan_policies WHERE id=?", (uid["id"],)).fetchone()
assert int(uid2["enabled"] or 0) == 1
ok("user-created daily policy is untouched after migrate")

print("ALL VULN SCAN OPT-IN E2E PASS")

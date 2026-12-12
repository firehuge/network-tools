"""Builtin nightly vuln scan is opt-in (disabled by default). Migration is one-time and conservative."""
import os, sys, json, tempfile
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
td = tempfile.mkdtemp(prefix="mmit-vuln-optin-")
os.environ["ITOPS_DB"] = os.path.join(td, "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"):
    os.environ[k] = "0"

import app.main  # noqa: F401  normal import order (avoids a main <-> main_p2 import cycle)
from app.db import init, q, ex
from app import scanner

ok = lambda m: print("PASS", m)

FLAG = scanner.NIGHTLY_VULN_OPT_IN_FLAG

def by_types():
    return {p["types"]: p for p in q("SELECT * FROM scan_policies")}

init()
pols = by_types()
nightly = pols["vuln"]
disc = pols["discovery"]
comp = pols["compliance,cert"]
assert nightly["name"] == "Nightly vulnerability scan — all assets"
assert nightly["builtin"] == 1 and nightly["who"] == "system"
assert nightly["schedule"] == "daily" and nightly["at_time"] == "01:00"
assert int(nightly["enabled"] or 0) == 0
assert nightly["next_run"] in (None, "")
ok("fresh seed: nightly vuln policy is disabled with next_run NULL")

assert disc["name"] == "Weekly discovery — all known subnets"
assert disc["schedule"] == "weekly" and disc["at_time"] == "02:00" and int(disc["dow"]) == 6
assert int(disc["enabled"] or 0) == 0 and disc["next_run"] in (None, "")
ok("fresh seed: weekly discovery is OFF until an operator opts in (Sunday 02:00, all known subnets)")

assert comp["name"] == "Weekly compliance (STIG/CIS/FIPS) + certificates — all assets"
assert comp["schedule"] == "weekly" and comp["at_time"] == "03:00" and int(comp["dow"]) == 5
assert int(comp["enabled"] or 0) == 0 and comp["next_run"] in (None, "")
ok("fresh seed: weekly compliance+certs is OFF until an operator opts in (Saturday 03:00, all assets)")

assert (q("SELECT v FROM settings WHERE k=?", (FLAG,), one=True) or {}).get("v") == "1"
ok("fresh seed records the one-time migration flag")

# --- existing install: unedited builtin is disabled once ---
ex("UPDATE scan_policies SET enabled=1, next_run=? WHERE id=?", ("2099-01-01 01:00:00", nightly["id"]))
ex("DELETE FROM settings WHERE k=?", (FLAG,))
scanner.migrate_nightly_vuln_opt_in()
nightly = q("SELECT * FROM scan_policies WHERE id=?", (nightly["id"],), one=True)
assert int(nightly["enabled"] or 0) == 0
assert nightly["next_run"] in (None, "")
assert (q("SELECT v FROM settings WHERE k=?", (FLAG,), one=True) or {}).get("v") == "1"
ok("migration disables an unedited system-seeded daily vuln policy and clears next_run")

# second run is a no-op even if we try to flip it first without clearing the flag
ex("UPDATE scan_policies SET enabled=1, next_run=? WHERE id=?", ("2099-01-02 01:00:00", nightly["id"]))
scanner.migrate_nightly_vuln_opt_in()
# Wait - I just re-enabled BEFORE calling migrate with flag already set.
# That's the "user re-enable survives restart" case. I shouldn't have set that
# as the "second run disables again" test. Let me split:
nightly = q("SELECT * FROM scan_policies WHERE id=?", (nightly["id"],), one=True)
assert int(nightly["enabled"] or 0) == 1
assert nightly["next_run"] == "2099-01-02 01:00:00"
ok("user re-enable survives a later migrate/restart (flag already set)")

# Disable again to test the untouched-builtin-once path in isolation, plus user-created.
# Reset to "already migrated, currently disabled" then add a user policy and a
# would-be match that is edited, then clear flag? No - if we clear the flag,
# re-running would disable a user-re-enabled builtin too, which is "before migration".
# For "user-created daily policies untouched", run migrate with flag cleared
# while a user policy is enabled, and the builtin is also still the unedited shape.

# Restore unedited enabled builtin + user-created + edited builtin-like row, clear flag.
ex("UPDATE scan_policies SET enabled=1, next_run=?, schedule='daily', types='vuln', builtin=1, who='system' WHERE id=?",
   ("2099-01-03 01:00:00", nightly["id"]))
uid = ex("INSERT INTO scan_policies(name,types,targets,cred_ids,schedule,at_time,dow,enabled,options,builtin,who) VALUES(?,?,?,?,?,?,?,?,?,0,'matt')",
         ("Matt daily vuln", "vuln", json.dumps({"assets": ["all"]}), "", "daily", "04:00", 0, 1, json.dumps({})))
ex("UPDATE scan_policies SET next_run=? WHERE id=?", ("2099-01-03 04:00:00", uid))
# Edited builtin lookalike: same name-ish but schedule changed to weekly — must not be touched.
# We won't invent a second builtin; change weekly discovery? No, leave weekly ones alone
# and add a fake builtin daily that is NOT types=vuln, plus a daily vuln whose who is not system.
other = ex("INSERT INTO scan_policies(name,types,targets,cred_ids,schedule,at_time,dow,enabled,options,builtin,who) VALUES(?,?,?,?,?,?,?,?,?,1,'system')",
           ("Nightly cert scan", "cert", json.dumps({"assets": ["all"]}), "", "daily", "01:00", 0, 1, json.dumps({})))
ex("UPDATE scan_policies SET next_run=? WHERE id=?", ("2099-01-03 01:00:00", other))
custom_who = ex("INSERT INTO scan_policies(name,types,targets,cred_ids,schedule,at_time,dow,enabled,options,builtin,who) VALUES(?,?,?,?,?,?,?,?,?,1,'matt')",
                ("Nightly vulnerability scan — all assets", "vuln", json.dumps({"assets": ["all"]}), "", "daily", "01:00", 0, 1, json.dumps({})))
ex("UPDATE scan_policies SET next_run=? WHERE id=?", ("2099-01-03 01:00:00", custom_who))
ex("DELETE FROM settings WHERE k=?", (FLAG,))
scanner.migrate_nightly_vuln_opt_in()
nightly = q("SELECT * FROM scan_policies WHERE id=?", (nightly["id"],), one=True)
user_p = q("SELECT * FROM scan_policies WHERE id=?", (uid,), one=True)
other_p = q("SELECT * FROM scan_policies WHERE id=?", (other,), one=True)
who_p = q("SELECT * FROM scan_policies WHERE id=?", (custom_who,), one=True)
assert int(nightly["enabled"] or 0) == 0 and nightly["next_run"] in (None, "")
assert int(user_p["enabled"] or 0) == 1 and user_p["next_run"] == "2099-01-03 04:00:00"
assert int(other_p["enabled"] or 0) == 1 and other_p["next_run"] == "2099-01-03 01:00:00"
assert int(who_p["enabled"] or 0) == 1 and who_p["next_run"] == "2099-01-03 01:00:00"
# weekly builtins stay off (opt-in; see test_no_auto_scan)
disc = q("SELECT * FROM scan_policies WHERE types='discovery'", one=True)
comp = q("SELECT * FROM scan_policies WHERE types='compliance,cert'", one=True)
assert int(disc["enabled"] or 0) == 0
assert int(comp["enabled"] or 0) == 0
ok("migration leaves user-created and non-matching policies alone")

# Idempotent second pass with flag set does not re-touch anything we just left enabled
scanner.migrate_nightly_vuln_opt_in()
user_p = q("SELECT * FROM scan_policies WHERE id=?", (uid,), one=True)
assert int(user_p["enabled"] or 0) == 1
ok("migration is idempotent once the flag is recorded")

# next_run helper: disabled => None
nightly = q("SELECT * FROM scan_policies WHERE types='vuln' AND who='system' AND builtin=1", one=True)
assert scanner.next_run(nightly) is None
ok("next_run is None while the nightly policy is disabled")

print("ALL VULN SCAN OPT-IN UNIT PASS")

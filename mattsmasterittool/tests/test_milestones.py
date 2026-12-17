"""Milestone reminder engine (0.39): schedule maths, one notice per milestone, one digest per org per day, idempotent across
restarts / repeated ticks, crash reconciliation without double-raising, renewal supersedes, tenancy split, admin-edited schedule,
legacy per-tick reminders stay quiet while a schedule is on, idempotent migration."""
import os, sys, tempfile, time, importlib, datetime as dt
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..")); sys.path.insert(0, ROOT)
os.environ["ITOPS_DB"] = os.path.join(tempfile.mkdtemp(prefix="mmit-ms-"), "itops.db")
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
os.environ["MMIT_E2E"] = "1"   # no single-team default-org adoption: this test models two orgs explicitly
def ok(m): print("PASS", m)
from app.db import conn, SCHEMA, init2, init3, init4, ex, q, now
with conn() as c: c.executescript(SCHEMA)
init2(); init3(); init4()
ex("INSERT OR REPLACE INTO settings(k,v) VALUES('seed2_done','1')")
from app.agents import init5; init5()
from app.reportview import init6; init6()
from app.agentless import init7; init7()
from app.content import init8; init8()
from app.scanner import init9; init9()
from app.p3db import init10, ensure_ticket_cols; init10(); ensure_ticket_cols()
from app.forms import init11; init11()
from app.remed import init12; init12()
from app.p4 import init13; init13()
from app.p4 import milestones as M
from app import alerts, runner

# ---- pure maths
D = M.DEFAULT_OFFSETS
assert M.milestone_for(400, D) is None and M.milestone_for(365, D) == "365" and M.milestone_for(300, D) == "365"
assert M.milestone_for(200, D) == "270" and M.milestone_for(23, D) == "23" and M.milestone_for(22, D) == "23" and M.milestone_for(8, D) == "9"
assert M.milestone_for(0, D) == "0" and M.milestone_for(-1, D, "daily", dt.date(2027, 1, 2)) == "after:2027-01-02"
assert M.milestone_for(-1, D, "weekly") == M.milestone_for(-7, D, "weekly") == "after:w0" and M.milestone_for(-8, D, "weekly") == "after:w1"
assert M.milestone_for(-3, D, "off") is None
ok("milestone maths: most recent milestone crossed, daily/weekly/off after due")
assert M.parse_offsets("30, 365 270;9") == [365, 270, 30, 9]
for bad in ("", "abc", "99999", ",".join(str(i) for i in range(70))):
    try: M.parse_offsets(bad); raise AssertionError(bad)
    except ValueError: pass
ok("schedule input validation")

# ---- migration idempotent and never overwrites an admin edit
ex("UPDATE ms_schedules SET offsets='[10, 5]', updated_by='admin' WHERE kind='contract'")
M.migrate(); M.migrate()
assert q("SELECT COUNT(*) n FROM ms_schedules", one=True)["n"] == len(M.KINDS) and M.schedules()["contract"]["offsets"] == [10, 5]
ex("UPDATE ms_schedules SET offsets=? WHERE kind='contract'", (str(D),))
assert M.schedules()["cert"]["enabled"] is False and M.covers("eol") and M.covers("contract") and M.covers("license") and not M.covers("cert")
ok("migration is idempotent, keeps admin edits; certificates default off")

# ---- two orgs, one asset EOL each + a contract in org A
oa = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('MS A', NULL, ?)", (now(),)); ob = ex("INSERT INTO orgs(name, parent_id, ts) VALUES('MS B', NULL, ?)", (now(),))
start = dt.date(2027, 1, 1); due = start + dt.timedelta(days=400)
a1 = ex("INSERT INTO assets(name, vendor, model, eol_date, org_id, demo) VALUES('ms-fw-a','ExampleCo','X100',?,?,0)", (due.isoformat(), oa))
a2 = ex("INSERT INTO assets(name, vendor, model, eol_date, org_id, demo) VALUES('ms-fw-b','ExampleCo','X200',?,?,0)", (due.isoformat(), ob))
c1 = ex("INSERT INTO contracts(kind, name, vendor, renewal_date, cost, org_id) VALUES('Support','ms support','ExampleCo',?,100,?)", ((start + dt.timedelta(days=40)).isoformat(), oa))

fired = []
real_fire = alerts.fire
def fire(kind, sev, msg, org_id=None, **kw):
    fired.append((kind, sev, org_id, msg)); return real_fire(kind, sev, msg, org_id=org_id, **kw)

# simulate 410 days, 3 ticks a day (before the digest hour, at it, later), plus a "restart" (module reload) every 50 days
for i in range(411):
    d = start + dt.timedelta(days=i)
    for hh in (3, 7, 15):
        M.run_once(now_dt=dt.datetime.combine(d, dt.time(hh, 0)), hour=7, fire=fire)
    if i % 50 == 0: M = importlib.reload(M)
expect = [str(o) for o in D] + [f"after:{(due + dt.timedelta(days=k)).isoformat()}" for k in range(1, 11)]
got = [r["milestone"] for r in q("SELECT milestone FROM ms_notices WHERE kind='eol' AND obj_id=? ORDER BY id", (a1,))]
assert got == expect, got
ok(f"asset EOL: exactly one notice per milestone over 410 days ({len(got)} notices: 18 before + daily after due)")
per_day = q("SELECT IFNULL(org_id,0) o, day, COUNT(*) n FROM ms_digests GROUP BY o, day HAVING n > 1")
assert not per_day, per_day
assert len([f for f in fired if f[2] == oa]) == q("SELECT COUNT(*) n FROM ms_digests WHERE org_id=? AND state='sent'", (oa,), one=True)["n"]
assert all(f[0] == "REMINDER_DIGEST" for f in fired)
ok("at most one digest per org per day across 3 ticks a day and module reloads; every digest raised exactly once")
# org A got the contract notices too, org B never did; digests carry their own org only
for f in fired:
    if f[2] == ob: assert "ms-fw-b" in f[3] and "ms-fw-a" not in f[3] and "ms support" not in f[3]
    if f[2] == oa: assert "ms-fw-b" not in f[3]
assert any("ms support" in f[3] for f in fired if f[2] == oa)
ok("tenancy: each org's digest lists only its own items")
# contract: due at day 40 -> first notice is the 60-day milestone (no flood of 365/270/...)
cg = [r["milestone"] for r in q("SELECT milestone FROM ms_notices WHERE kind='contract' AND obj_id=? ORDER BY id", (c1,))]
assert cg[0] == "60" and "365" not in cg and cg[1:8] == ["30", "23", "16", "9", "7", "6", "5"], cg
ok("item added late gets only the current milestone, then the rest of the series")
# digest audit + severity
assert q("SELECT COUNT(*) n FROM audit WHERE action LIKE 'Reminder digest #%'", one=True)["n"] == q("SELECT COUNT(*) n FROM ms_digests WHERE state='sent'", one=True)["n"]
assert q("SELECT severity FROM ms_digests WHERE day=?", (due.isoformat(),), one=True)["severity"] == "high"
ok("every digest is audited; due-day digest is high severity")

# ---- renewal supersedes pending notices (due date moved before the digest went out)
day = start + dt.timedelta(days=420)
c2 = ex("INSERT INTO contracts(kind, name, vendor, renewal_date, cost, org_id) VALUES('Support','ms renew','ExampleCo',?,1,?)", ((day + dt.timedelta(days=5)).isoformat(), ob))
M.collect(today=day)
assert q("SELECT state FROM ms_notices WHERE kind='contract' AND obj_id=?", (c2,), one=True)["state"] == "pending"
ex("UPDATE contracts SET renewal_date=? WHERE id=?", ((day + dt.timedelta(days=400)).isoformat(), c2))
M.collect(today=day)
assert [r["state"] for r in q("SELECT state FROM ms_notices WHERE kind='contract' AND obj_id=?", (c2,))] == ["superseded"]
ok("renewed contract: the pending notice for the old date is superseded, nothing is sent for it")

# ---- crash reconciliation: claimed digest with its alert already raised -> marked sent, not raised again
n0 = len(fired)
did = ex("INSERT INTO ms_digests(org_id, day, state, created_ts) VALUES(?,?,?,datetime('now','localtime','-1 hour'))", (ob, "2030-01-01", "claimed"))
ex("INSERT INTO ms_notices(kind, obj_id, org_id, due_date, milestone, days_left, label, level, state, digest_id, created_ts) VALUES('eol',?,?,'2030-01-09','9',9,'x','warning','sent',?,?)", (a2, ob, did, now()))
real_fire("REMINDER_DIGEST", "warning", f"Reminder digest #{did} for 2030-01-01: 1 renewal / end-of-life notice(s).\n- x", org_id=ob)
alerts.fire = fire
M.reconcile()
assert len(fired) == n0 and q("SELECT state FROM ms_digests WHERE id=?", (did,), one=True)["state"] == "sent"
# claimed digest whose alert never got raised -> raised once now, then never again
did2 = ex("INSERT INTO ms_digests(org_id, day, state, created_ts) VALUES(?,?,?,datetime('now','localtime','-1 hour'))", (ob, "2030-01-02", "claimed"))
ex("INSERT INTO ms_notices(kind, obj_id, org_id, due_date, milestone, days_left, label, level, state, digest_id, created_ts) VALUES('eol',?,?,'2030-01-09','7',7,'y','high','sent',?,?)", (a2, ob, did2, now()))
M.reconcile(); M.reconcile()
assert len(fired) == n0 + 1 and q("SELECT state FROM ms_digests WHERE id=?", (did2,), one=True)["state"] == "sent"
alerts.fire = real_fire
ok("crash recovery: an already-raised digest is never raised again; a lost one is raised exactly once")

# ---- legacy per-tick reminders stay quiet while the engine owns the kind, and come back when it is off
ex("DELETE FROM alerts WHERE kind='RENEWAL'")
c3 = ex("INSERT INTO contracts(kind, name, vendor, renewal_date, cost) VALUES('Support','legacy one','ExampleCo',?,1)", ((dt.date.today() + dt.timedelta(days=10)).isoformat(),))
runner.finance_alerts(); assert not q("SELECT 1 FROM alerts WHERE kind='RENEWAL'")
ex("UPDATE ms_schedules SET enabled=0 WHERE kind='contract'")
runner.finance_alerts(); assert q("SELECT 1 FROM alerts WHERE kind='RENEWAL'")
M.collect(); assert not q("SELECT 1 FROM ms_notices WHERE kind='contract' AND state='pending'")
ok("legacy RENEWAL alert is quiet while contracts are on the schedule; schedule off -> legacy alert back, pending notices dropped")
time.sleep(0.5)
print("ALL MILESTONES PASS")

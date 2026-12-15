"""B-33: schedule expressions (app/crontab.py): parsing, simple-to-cron compile, next run in a time zone, daylight saving, minimum gap, descriptions."""
import os, sys, datetime as dt
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app import crontab as C
def ok(m): print("PASS", m)
U = dt.timezone.utc
def at(y, mo, d, h=0, mi=0): return dt.datetime(y, mo, d, h, mi, tzinfo=U)
def nx(expr, after, tz="UTC"): return C.next_after(expr, after, tz)

assert C.compile_simple("daily", "06:30") == "30 6 * * *" and C.compile_simple("weekdays", "07:05") == "5 7 * * 1-5" and C.compile_simple("hourly", "00:15") == "15 * * * *"
assert C.compile_simple("weekly", "08:00", dow=0) == "0 8 * * 0" and C.compile_simple("monthly", "01:00", dom=28) == "0 1 28 * *"; ok("simple schedules compile to cron")
for bad in (("daily", "25:00"), ("daily", "6:3"), ("weekly", "06:00", 9), ("monthly", "06:00", 1, 29), ("yearly", "06:00")):
    try: C.compile_simple(*bad); raise SystemExit("accepted " + repr(bad))
    except ValueError: pass
ok("simple schedules refuse bad times, weekdays, month days and names")
for bad in ("", "* * * *", "* * * * * *", "61 * * * *", "* 24 * * *", "*/0 * * * *", "a b c d e", "5-1 * * * *", "* * 32 * *", "* * * 13 *", "* * * * 8", "x" * 200):
    try: C.parse(bad); raise SystemExit("accepted " + repr(bad))
    except ValueError: pass
ok("cron parser refuses malformed expressions with ValueError")
c = C.parse("*/15 8-10 * jan,mar mon-fri"); assert c.minutes == {0, 15, 30, 45} and c.hours == {8, 9, 10} and c.months == {1, 3} and c.dows == {1, 2, 3, 4, 5}; ok("lists, ranges, steps and names")
assert C.parse("0 0 * * 7").dows == {0} and C.parse("0 0 * * sun").dows == {0} and C.parse("@daily").expr == "0 0 * * *"; ok("weekday 7 and sun are Sunday; macros")

assert nx("30 6 * * *", at(2026, 12, 15, 6, 29)) == at(2026, 12, 15, 6, 30) and nx("30 6 * * *", at(2026, 12, 15, 6, 30)) == at(2026, 12, 16, 6, 30); ok("next run is strictly after the reference time")
assert nx("0 9 * * 1", at(2026, 12, 15)) == at(2026, 12, 21, 9, 0) and nx("0 9 1 * *", at(2026, 12, 15)) == at(2027, 1, 1, 9, 0); ok("weekly and monthly")
assert nx("0 0 29 2 *", at(2026, 12, 15)) == at(2028, 2, 29, 0, 0); ok("29 February waits for a leap year")
assert nx("0 0 31 4 *", at(2026, 12, 15)) is None; ok("an impossible date returns None, not a loop")
# day-of-month and day-of-week both restricted: either matches (standard cron)
assert nx("0 0 13 * fri", at(2026, 12, 1)) == at(2026, 12, 4, 0, 0) and nx("0 0 13 * fri", at(2026, 12, 5)) == at(2026, 12, 11, 0, 0); ok("day-of-month OR day-of-week when both are set")
# time zones
assert nx("0 9 * * *", at(2026, 7, 1), "America/Chicago") == at(2026, 7, 1, 14, 0) and nx("0 9 * * *", at(2026, 12, 1), "America/Chicago") == at(2026, 12, 1, 15, 0); ok("09:00 in Chicago is 14:00 UTC in summer and 15:00 UTC in winter")
# spring forward 2026-03-08 02:30 does not exist in Chicago: that day is skipped, the next day runs
assert nx("30 2 * * *", at(2026, 3, 8, 0, 0), "America/Chicago") == at(2026, 3, 9, 7, 30); ok("a time inside the spring-forward gap is skipped that day")
# fall back 2026-11-01 01:30 happens twice: one run, the first occurrence (05:30 UTC)
r1 = nx("30 1 * * *", at(2026, 11, 1, 0, 0), "America/Chicago"); r2 = nx("30 1 * * *", r1, "America/Chicago")
assert r1 == at(2026, 11, 1, 6, 30); assert r2 == at(2026, 11, 2, 7, 30); ok("a repeated hour on fall-back runs once")
assert (nx("0 * * * *", at(2026, 3, 8, 7, 30), "America/Chicago")) == at(2026, 3, 8, 8, 0); ok("hourly continues across the DST change")
assert C.min_gap_minutes("*/5 * * * *") == 5 and C.min_gap_minutes("0 * * * *") == 60 and C.min_gap_minutes("0 6 * * *") == 1440 and C.min_gap_minutes("0 0 29 2 *") > 10 ** 6; ok("minimum gap")
assert C.describe("30 6 * * *") == "Every day at 06:30" and C.describe("0 7 * * 1-5") == "Weekdays at 07:00" and C.describe("0 8 * * 0") == "Every Sunday at 08:00" and C.describe("0 1 5 * *") == "Monthly on day 5 at 01:00" and C.describe("5 * * * *").startswith("Every hour"); ok("plain-English summaries")
assert C.describe("*/7 3 * * *") == "Cron: */7 3 * * *" and C.describe("junk") == "junk"; ok("anything else shows the expression")
print("ALL PASS")

"""Schedule expressions for report scheduling (B-33): pure, no I/O, no FastAPI.

Two ways to say when: a simple form (hourly, daily, weekdays, weekly, monthly) that is compiled to a standard five-field cron expression, or a
custom cron expression typed by the user. One engine computes the next run, in the schedule's IANA time zone, so daylight saving never skips or
doubles a run.

Cron fields: minute hour day-of-month month day-of-week. Each field takes *, a number, a range a-b, a list a,b,c, and steps (*/n, a-b/n, a/n).
Month and weekday names (jan..dec, mon..sun) work; weekday 0 and 7 are both Sunday. As in standard cron, when both day-of-month and day-of-week
are restricted, a day matches if either one matches. Macros @hourly, @daily, @weekly, @monthly are accepted. Seconds are not supported.
A wall-clock time that does not exist on a daylight-saving day (the spring-forward gap) is skipped for that day; one that happens twice
(fall back) runs once, at its first occurrence."""
from __future__ import annotations
import re, datetime as dt
from dataclasses import dataclass
from zoneinfo import ZoneInfo

MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}
DAYS = {d: i for i, d in enumerate(("sun", "mon", "tue", "wed", "thu", "fri", "sat"))}
MACROS = {"@hourly": "0 * * * *", "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@weekly": "0 0 * * 0", "@monthly": "0 0 1 * *"}
FREQS = ("hourly", "daily", "weekdays", "weekly", "monthly")
WEEKDAY_NAMES = ("Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday")

@dataclass(frozen=True)
class Cron:
    expr: str
    minutes: frozenset
    hours: frozenset
    doms: frozenset
    months: frozenset
    dows: frozenset
    dom_any: bool
    dow_any: bool

def _field(text, lo, hi, names=None, what="field"):
    out = set()
    if not text: raise ValueError(f"empty {what}")
    for part in text.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            if not s.isdigit() or int(s) < 1: raise ValueError(f"bad step in {what}: {s!r}")
            step = int(s)
        def val(t):
            t = t.lower()
            if names and t in names: return names[t]
            if not re.fullmatch(r"\d{1,2}", t): raise ValueError(f"bad value in {what}: {t!r}")
            return int(t)
        if part == "*": a, b = lo, hi
        elif "-" in part:
            x, y = part.split("-", 1); a, b = val(x), val(y)
        else:
            a = val(part); b = hi if step > 1 else a
        if a < lo or b > hi or a > b: raise ValueError(f"{what} out of range ({lo}-{hi}): {part!r}")
        out.update(range(a, b + 1, step))
    if what == "weekday" and 7 in out: out.discard(7); out.add(0)
    return frozenset(out)

def parse(expr):
    """Cron expression -> Cron. Raises ValueError with a plain message for anything it cannot read."""
    e = (expr or "").strip().lower()
    e = MACROS.get(e, e)
    if len(e) > 120: raise ValueError("expression is too long")
    p = e.split()
    if len(p) != 5: raise ValueError("a schedule needs five fields: minute hour day-of-month month day-of-week")
    mi = _field(p[0], 0, 59, what="minute"); ho = _field(p[1], 0, 23, what="hour")
    dom = _field(p[2], 1, 31, what="day-of-month"); mo = _field(p[3], 1, 12, MONTHS, "month")
    dw = _field(p[4], 0, 7, DAYS, "weekday")
    return Cron(" ".join(p), mi, ho, dom, mo, dw, p[2].startswith("*"), p[4].startswith("*"))

def _hhmm(at):
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", (at or "").strip())
    if not m or int(m[1]) > 23 or int(m[2]) > 59: raise ValueError("time must be HH:MM (24 hour)")
    return int(m[1]), int(m[2])

def compile_simple(freq, at="06:00", dow=1, dom=1):
    """Simple schedule -> cron expression. hourly uses the minute of 'at'; weekly takes dow 0-6 (0 = Sunday); monthly takes dom 1-28."""
    if freq not in FREQS: raise ValueError("pick hourly, daily, weekdays, weekly or monthly")
    h, m = _hhmm(at)
    if freq == "hourly": return f"{m} * * * *"
    if freq == "daily": return f"{m} {h} * * *"
    if freq == "weekdays": return f"{m} {h} * * 1-5"
    if freq == "weekly":
        d = int(dow)
        if not 0 <= d <= 6: raise ValueError("weekday must be 0 (Sunday) to 6 (Saturday)")
        return f"{m} {h} * * {d}"
    d = int(dom)
    if not 1 <= d <= 28: raise ValueError("day of month must be 1 to 28 (so every month has it)")
    return f"{m} {h} {d} * *"

def _day_ok(c, d):
    if d.month not in c.months: return False
    dom_ok = d.day in c.doms; dow_ok = ((d.weekday() + 1) % 7) in c.dows
    if c.dom_any and c.dow_any: return True
    if c.dom_any: return dow_ok
    if c.dow_any: return dom_ok
    return dom_ok or dow_ok

def _utc(local):
    return local.astimezone(dt.timezone.utc)

def next_after(expr, after_utc, tz="UTC", limit_days=366 * 6):
    """First run strictly after after_utc (an aware or naive-UTC datetime), as an aware UTC datetime; None if the expression never fires."""
    c = expr if isinstance(expr, Cron) else parse(expr)
    z = ZoneInfo(tz or "UTC")
    if after_utc.tzinfo is None: after_utc = after_utc.replace(tzinfo=dt.timezone.utc)
    la = after_utc.astimezone(z); day = la.date()
    for i in range(limit_days):
        d = day + dt.timedelta(days=i)
        if not _day_ok(c, d): continue
        for h in sorted(c.hours):
            for m in sorted(c.minutes):
                cand = dt.datetime(d.year, d.month, d.day, h, m, tzinfo=z)
                if _utc(cand).astimezone(z).replace(tzinfo=None) != cand.replace(tzinfo=None): continue   # not a real wall-clock time that day
                u = _utc(cand)
                if u > after_utc: return u
    return None

def upcoming(expr, after_utc, tz="UTC", n=5):
    out = []; t = after_utc
    for _ in range(n):
        t = next_after(expr, t, tz)
        if t is None: break
        out.append(t)
    return out

def min_gap_minutes(expr, tz="UTC", n=8, start=None):
    """Smallest gap in minutes between the next n runs (how often it fires at worst)."""
    t0 = start or dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    runs = upcoming(expr, t0, tz, n)
    if len(runs) < 2: return 10 ** 9
    return min(int((b - a).total_seconds() // 60) for a, b in zip(runs, runs[1:]))

def describe(expr):
    """Short plain-English summary of common expressions; the raw expression otherwise."""
    try: c = parse(expr)
    except ValueError: return expr
    e = c.expr; p = e.split()
    if re.fullmatch(r"\d+ \* \* \* \*", e): return f"Every hour at minute {int(p[0]):02d}"
    if re.fullmatch(r"\d+ \d+ \* \* \*", e): return f"Every day at {int(p[1]):02d}:{int(p[0]):02d}"
    if re.fullmatch(r"\d+ \d+ \* \* 1-5", e): return f"Weekdays at {int(p[1]):02d}:{int(p[0]):02d}"
    if re.fullmatch(r"\d+ \d+ \* \* [0-7]", e): return f"Every {WEEKDAY_NAMES[int(p[4]) % 7]} at {int(p[1]):02d}:{int(p[0]):02d}"
    if re.fullmatch(r"\d+ \d+ \d+ \* \*", e): return f"Monthly on day {int(p[2])} at {int(p[1]):02d}:{int(p[0]):02d}"
    return "Cron: " + e

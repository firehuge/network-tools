"""Renewal scheduling policy: renew-before, ARI, maintenance windows, cert groups, exposure.

Precedence (most specific wins, field by field):  binding > cert > group > device > global.
A field left unset at one level falls through to the next. When a cert/binding is in several groups that set
the same field differently, the conflict is flagged and the MOST RESTRICTIVE value is used:
  renew_before_days -> the largest (renew earliest)      honor_ari -> True if any group says True
  issue_early      -> False if any group says False      windows   -> all must be open (intersection)

Policy fields
  renew_before_days  int    renew when this many days of validity remain. Unset (default) = automatic:
                            the CA's ARI window if it has one, else when 1/3 of the lifetime is left
  honor_ari          bool   also renew at the CA's ARI suggested time if that is earlier (default True)
  windows            [id]   maintenance windows; empty = deploy any time
  issue_early        bool   issue as soon as renewal is due even outside the window, deploy later (default True)

Windows
  one-off   {"kind": "oneoff", "start": ISO8601, "end": ISO8601}
  recurring {"kind": "recurring", "tz": "America/Chicago", "days": ["sun"], "start": "01:00", "duration_minutes": 120}
            or {"kind": "recurring", "tz": ..., "cron": "0 1 * * 0", "duration_minutes": 120}  (minute hour * * dow)
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import ipaddress
from dataclasses import dataclass, field
from zoneinfo import ZoneInfo

UTC = dt.timezone.utc
DEFAULTS = {"renew_before_days": None, "honor_ari": True, "windows": [], "issue_early": True}
FIELDS = tuple(DEFAULTS)
LEVELS = ("binding", "cert", "group", "device", "global")
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


# --------------------------------------------------------------------------------------------- windows
def _cron_matches(cron: str, local: dt.datetime) -> bool:
    minute, hour, dom, mon, dow = cron.split()

    def ok(spec, v, lo, hi):
        if spec == "*":
            return True
        for part in spec.split(","):
            if "-" in part:
                a, b = part.split("-")
                if int(a) <= v <= int(b):
                    return True
            elif int(part) == v:
                return True
        return False
    cron_dow = (local.weekday() + 1) % 7  # cron: 0=Sunday
    return ok(minute, local.minute, 0, 59) and ok(hour, local.hour, 0, 23) and ok(dom, local.day, 1, 31) \
        and ok(mon, local.month, 1, 12) and (ok(dow, cron_dow, 0, 6) or (dow.strip() == "7" and cron_dow == 0))


def _recurring_starts(w: dict, around: dt.datetime, days_back=8, days_fwd=62):
    """Yield (start, end) UTC occurrences of a recurring window between around-8d and around+62d."""
    tz = ZoneInfo(w.get("tz") or "UTC")
    dur = dt.timedelta(minutes=int(w.get("duration_minutes", 60)))
    base = around.astimezone(tz).replace(second=0, microsecond=0)
    day0 = (base - dt.timedelta(days=days_back)).date()
    if w.get("cron"):
        minute, hour = w["cron"].split()[:2]
        hours = range(24) if hour == "*" else [int(h) for h in hour.split(",")]
        minutes = range(0, 60) if minute == "*" else [int(m) for m in minute.split(",")]
        for i in range(days_back + days_fwd):
            d = day0 + dt.timedelta(days=i)
            for h in hours:
                for m in minutes:
                    local = dt.datetime(d.year, d.month, d.day, h, m, tzinfo=tz)
                    if _cron_matches(w["cron"], local):
                        s = local.astimezone(UTC)
                        yield s, s + dur
        return
    days = w.get("days") or DAYS
    days = DAYS if days in ("daily", ["daily"]) else [x.lower()[:3] for x in days]
    hh, mm = (int(x) for x in (w.get("start") or "00:00").split(":"))
    for i in range(days_back + days_fwd):
        d = day0 + dt.timedelta(days=i)
        if DAYS[d.weekday()] in days:
            local = dt.datetime(d.year, d.month, d.day, hh, mm, tzinfo=tz)  # zoneinfo handles DST
            s = local.astimezone(UTC)
            yield s, s + dur


def occurrences(w: dict, around: dt.datetime):
    if w.get("kind") == "oneoff":
        s, e = dt.datetime.fromisoformat(w["start"]), dt.datetime.fromisoformat(w["end"])
        s, e = (s if s.tzinfo else s.replace(tzinfo=UTC)), (e if e.tzinfo else e.replace(tzinfo=UTC))
        return [(s.astimezone(UTC), e.astimezone(UTC))]
    return list(_recurring_starts(w, around))


def window_open(w: dict, t: dt.datetime) -> bool:
    return any(s <= t < e for s, e in occurrences(w, t))


def all_open(windows: list[dict], t: dt.datetime) -> bool:
    return all(window_open(w, t) for w in windows)


def next_open(windows: list[dict], t: dt.datetime, horizon_days=60) -> dt.datetime | None:
    """Earliest time >= t when every window is open (None = never within the horizon)."""
    if not windows:
        return t
    if all_open(windows, t):
        return t
    # an intersection of intervals starts at the latest of their starts, so checking every start is enough
    cands = sorted({s for w in windows for s, _ in occurrences(w, t) if t <= s <= t + dt.timedelta(days=horizon_days)})
    return next((s for s in cands if all_open(windows, s)), None)


# --------------------------------------------------------------------------------------------- resolution
@dataclass
class Effective:
    values: dict
    source: dict                      # field -> level that set it
    conflicts: list = field(default_factory=list)


def merge_groups(group_policies: list[tuple[str, dict]]) -> tuple[dict, list]:
    """Combine several groups' policies with the most-restrictive rule; return (merged, conflicts)."""
    merged, conflicts = {}, []
    for f in FIELDS:
        vals = [(g, p[f]) for g, p in group_policies if p.get(f) is not None]
        if not vals:
            continue
        distinct = {repr(v) for _, v in vals}
        if len(distinct) > 1:
            conflicts.append({"field": f, "groups": {g: v for g, v in vals}})
        if f == "renew_before_days":
            merged[f] = max(v for _, v in vals)  # more days before expiry = renew earlier = more restrictive
        elif f == "honor_ari":
            merged[f] = any(v for _, v in vals)
        elif f == "issue_early":
            merged[f] = all(v for _, v in vals)
        elif f == "windows":
            merged[f] = sorted({x for _, v in vals for x in v})
    return merged, conflicts


def resolve(levels: dict[str, dict | None], group_policies: list[tuple[str, dict]] | None = None) -> Effective:
    """levels: {"binding": {...}, "cert": {...}, "device": {...}, "global": {...}}; groups merged separately."""
    gmerged, conflicts = merge_groups(group_policies or [])
    stack = {**{k: (levels.get(k) or {}) for k in LEVELS}, "group": gmerged}
    vals, src = {}, {}
    for f in FIELDS:
        for lvl in LEVELS:
            v = stack[lvl].get(f)
            if v is not None:
                vals[f], src[f] = v, lvl
                break
        else:
            vals[f], src[f] = DEFAULTS[f], "default"
    return Effective(vals, src, conflicts)


# --------------------------------------------------------------------------------------------- schedule
def renew_time(not_after: dt.datetime, policy: dict, ari_renew_at: dt.datetime | None = None,
               auto_renew_at: dt.datetime | None = None) -> dt.datetime:
    """auto_renew_at: ACR's automatic time (ARI, else 1/3 of lifetime left) used when renew_before_days is unset."""
    days = policy.get("renew_before_days")
    if days is None:
        t = auto_renew_at or ari_renew_at or not_after - dt.timedelta(days=30)
    else:
        t = not_after - dt.timedelta(days=int(days))
    if policy.get("honor_ari") and ari_renew_at:
        t = min(t, ari_renew_at)
    return t


@dataclass
class Plan:
    renew_at: dt.datetime | None
    issue_now: bool
    deploy_now: bool
    next_deploy: dt.datetime | None
    warnings: list


def plan(now: dt.datetime, policy: dict, windows: list[dict], *, latest_not_after, latest_ari_renew_at=None,
         pending_version: bool, deployed_not_after=None, auto_renew_at=None) -> Plan:
    """Decide what the scheduler may do for one binding right now."""
    warns = []
    renew_at = renew_time(latest_not_after, policy, latest_ari_renew_at, auto_renew_at) if latest_not_after else None
    renew_due = renew_at is None or now >= renew_at
    open_now = all_open(windows, now) if windows else True
    nxt = next_open(windows, now) if windows else now
    issue_now = renew_due and (policy.get("issue_early", True) or open_now)
    deploy_now = pending_version and open_now
    next_deploy = (now if open_now else nxt) if pending_version else None
    exp = deployed_not_after or latest_not_after
    if windows and nxt is None:
        warns.append("no maintenance window opens in the next 60 days")
    if windows and exp and nxt and nxt > exp:
        warns.append(f"certificate expires {exp:%Y-%m-%d %H:%M} UTC before the next window opens {nxt:%Y-%m-%d %H:%M} UTC")
    if windows and renew_at and nxt and not policy.get("issue_early", True) and renew_at < now and not open_now:
        warns.append("renewal is due but issue_early is off and no window is open")
    return Plan(renew_at, issue_now, deploy_now, next_deploy, warns)


# --------------------------------------------------------------------------------------------- exposure
EXTERNAL_BINDINGS = {"gp-portal", "gp-gateway", "globalprotect", "client-ssl", "vip", "iis-site", "ssl-vpn", "files"}
INTERNAL_BINDINGS = {"webgui", "mgmt-web", "https-server", "www-ssl", "api-ssl", "https", "mgmt", "ssl-tls-profile"}


def issuer_type(issuer_kind: str, settings: dict) -> str:
    """public-acme | public-acme-test | public-ca | private-ca | lab-test-ca"""
    if issuer_kind == "acme":
        if settings.get("private"):  # step-ca, EJBCA/Keyfactor ACME, AD CS ACME add-ons
            return "private-ca"
        d = (settings.get("directory") or "").lower()
        return "public-acme-test" if any(t in d for t in ("staging", "pebble", "test-api", "api.test4")) or d.startswith("https://localhost") else "public-acme"
    if issuer_kind in ("adcs", "vault-pki", "aws-pca", "ejbca", "keyfactor", "venafi-tpp"):
        return "private-ca"
    if issuer_kind in ("digicert", "sectigo"):
        return "public-ca"
    return "lab-test-ca"


def _is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


def suggest_exposure(binding: dict, names: list[str], resolver=None) -> tuple[str, str]:
    """(exposure, reason). resolver(name) -> list[ip] (inject for tests; None = no DNS lookups)."""
    t = (binding.get("type") or "").lower()
    if any(k in t for k in ("gp-", "globalprotect", "ssl-vpn", "vip")) or binding.get("exposure_hint") == "external":
        return "external", f"service type {t} is user/Internet facing"
    if resolver:
        for n in names:
            try:
                ips = resolver(n)
            except Exception:
                continue
            if any(_is_public_ip(i) for i in ips):
                return "external", f"{n} resolves to a public IP"
    if t in INTERNAL_BINDINGS or "mgmt" in t:
        return "internal", f"service type {t} is management/internal"
    if t in EXTERNAL_BINDINGS:
        return "internal", f"service type {t} can be public; no public DNS found, so internal until overridden"
    return "internal", "default (no public DNS, not a known external service)"


# --------------------------------------------------------------------------------------------- groups
def rule_matches(rules: dict, item: dict) -> bool:
    """rules: {"device_kind": [...], "issuer_type": [...], "exposure": [...], "name_glob": "...", "tag": "...", "cn_glob": "..."}
    item: {"device_kind", "issuer_type", "exposure", "name", "cn", "tags": [...]}. Empty rules match nothing."""
    if not rules:
        return False
    for k in ("device_kind", "issuer_type", "exposure"):
        if rules.get(k) and item.get(k) not in rules[k]:
            return False
    if rules.get("name_glob") and not fnmatch.fnmatch(item.get("name", ""), rules["name_glob"]):
        return False
    if rules.get("cn_glob") and not fnmatch.fnmatch(item.get("cn", ""), rules["cn_glob"]):
        return False
    if rules.get("tag") and rules["tag"] not in (item.get("tags") or []):
        return False
    return True

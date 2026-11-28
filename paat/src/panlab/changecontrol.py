"""Change control around a live push: PAN-OS commit/config locks and a PAAT per-target lock.

Locks
-----
``hold(...)`` wraps apply and rollback. It

1. takes a PAAT lock file for the target (``data/<customer>/locks/<target>.json``) so two PAAT users cannot push to
   the same device at once. A lock older than ``LOCK_TTL`` is treated as abandoned and taken over (audited);
2. reads the device's config and commit locks (and, for a Panorama push, the commit locks on each target firewall)
   and refuses when another administrator holds one. Locks PAAT left behind (comment starts with ``panlab:``) from a
   session that no longer holds the PAAT lock are released first;
3. takes a config lock and a commit lock on the device with the comment ``panlab:<session> <CR> <actor>``;
4. always releases both device locks and the PAAT lock afterwards, and writes an audit line for take and release.

Device handles without lock support (offline configs, simple test fakes) skip the device part; the PAAT lock still
applies.
"""

from __future__ import annotations

import json
import os
import re
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterator

LOCK_TTL = timedelta(minutes=20)
PAAT_COMMENT = "panlab:"


class LockBusy(Exception):
    """Someone else holds a lock; nothing was written."""


def _now():
    from panlab.pusher import now
    return now()


def _audit(profile, **rec) -> None:
    from panlab.pusher import audit
    audit(profile, **rec)


# ---------------------------------------------------------------- PAAT lock file

def _lock_path(profile, target: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9_.-]", "_", target)
    return profile.data_dir("locks") / f"{safe}.json"


def paat_lock(profile, target: str) -> dict | None:
    """Current PAAT lock for a target, or None. Includes ``expired`` when older than LOCK_TTL."""
    p = _lock_path(profile, target)
    try:
        rec = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    try:
        rec["expired"] = _now() - datetime.fromisoformat(rec["since"]) > LOCK_TTL
    except (KeyError, ValueError):
        rec["expired"] = True
    return rec


def _take_paat(profile, target: str, rec: dict) -> None:
    p = _lock_path(profile, target)
    for _ in range(2):
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            cur = paat_lock(profile, target)
            if cur and not cur["expired"]:
                raise LockBusy(f"PAAT lock on {target} is held by {cur.get('actor')} for {cur.get('action')} of session "
                               f"{cur.get('session')} since {cur.get('since')}; try again when it finishes")
            _audit(profile, action="lock-expired", result="ok", target=target, session=rec["session"], actor=rec["actor"],
                   detail=f"took over abandoned PAAT lock from {cur.get('actor') if cur else '?'} "
                          f"(session {cur.get('session') if cur else '?'}, since {cur.get('since') if cur else '?'})")
            p.unlink(missing_ok=True)
            continue
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(rec, f)
        return
    raise LockBusy(f"could not take the PAAT lock on {target}")


def _release_paat(profile, target: str, session: str) -> None:
    cur = paat_lock(profile, target)
    if cur and cur.get("session") == session:
        _lock_path(profile, target).unlink(missing_ok=True)


# ---------------------------------------------------------------- device locks

_CLOCK = re.compile(r"\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\w+)\s+(\d{4})")
_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
CT_NAME = "America/Chicago"


def clock_offset(clock_text: str, when_utc: datetime | None = None) -> tuple[timedelta, str] | None:
    """Device clock (``show clock`` text, e.g. "Sat Nov 28 14:49:29 PST 2026") -> (offset from UTC, zone label).

    The device's own time zone setting is not always readable (a Panorama-managed firewall takes it from a template), so the
    offset is the device's wall clock minus real UTC, rounded to 15 minutes. The label is the abbreviation the device printed.
    """
    from datetime import timezone
    m = _CLOCK.search(clock_text or "")
    if not m or m.group(1).lower() not in _MONTHS:
        return None
    dev = datetime(int(m.group(7)), _MONTHS.index(m.group(1).lower()) + 1, int(m.group(2)), int(m.group(3)),
                   int(m.group(4)), int(m.group(5)))
    utc = (when_utc or datetime.now(timezone.utc)).replace(tzinfo=None)
    quarter = round((dev - utc).total_seconds() / 900)
    return timedelta(minutes=15 * quarter), m.group(6)


def to_chicago(created: str, offset: timedelta | None, label: str = "") -> dict:
    """A device lock time ("2026/11/28 13:59:49" on the device's clock) -> raw, UTC and America/Chicago forms."""
    from datetime import timezone
    from zoneinfo import ZoneInfo
    out = {"created": created, "device_zone": label}
    try:
        naive = datetime.strptime(created, "%Y/%m/%d %H:%M:%S")
    except ValueError:
        return out
    if offset is None:
        return out
    utc = (naive - offset).replace(tzinfo=timezone.utc)
    ct = utc.astimezone(ZoneInfo(CT_NAME))
    out.update(created_utc=utc.isoformat(timespec="seconds"), created_ct=ct.strftime("%Y-%m-%d %H:%M:%S ") + ct.tzname())
    return out


def parse_locks(res, kind: str, where: str = "", clock: tuple[timedelta, str] | None = None) -> list[dict]:
    """``show config-locks`` / ``show commit-locks`` result element -> [{kind, admin, scope, created, comment, where, ...}].

    With the device clock (see ``clock_offset``) each lock also carries ``created_ct``, its time in America/Chicago.
    """
    out = []
    if res is None:
        return out
    for e in res.iter("entry"):
        created = (e.findtext("created") or "").strip()
        out.append({"kind": kind, "admin": e.get("name") or "", "scope": (e.findtext("name") or "").strip(),
                    "created": created, "comment": (e.findtext("comment") or "").strip(), "where": where,
                    **(to_chicago(created, clock[0], clock[1]) if clock else {})})
    return out


def device_locks(dev, serials: list[str] | None = None) -> list[dict] | None:
    """Every config and commit lock on the device (and commit locks on managed firewalls). None = not supported."""
    if not hasattr(dev, "locks"):
        return None
    out = list(dev.locks())
    for sn in serials or []:
        if hasattr(dev, "locks_on"):
            out += dev.locks_on(sn)
    return out


def push_serials(s: dict) -> list[str]:
    """Firewall serials a Panorama push session will commit-all to.

    A step limited to serials names them. A step that pushes a device group "to all members" names none, so the members
    are read from the Panorama config backed up at prepare (``device-group/entry/devices/entry``).
    """
    import xml.etree.ElementTree as ET
    seen: list[str] = []
    all_members: list[str] = []
    for p in s.get("push_plan") or []:
        if p.get("api") not in (None, "type=commit&action=all"):
            continue
        try:
            root = ET.fromstring(p.get("cmd") or "")
        except ET.ParseError:
            continue
        for dg in root.iter("entry"):
            devs = dg.findall("./devices/entry")
            if devs:
                seen += [d.get("name") for d in devs if d.get("name") and d.get("name") not in seen]
            elif dg.get("name") and _is_dg_entry(root, dg):
                all_members.append(dg.get("name"))
    if all_members and s.get("backup"):
        for sn in dg_members(Path(s["backup"]), all_members):
            if sn not in seen:
                seen.append(sn)
    return seen


def _is_dg_entry(root, el) -> bool:
    for dg_parent in root.iter("device-group"):
        if el in list(dg_parent):
            return True
    return False


def dg_members(backup, groups: list[str] | None = None) -> list[str]:
    """Serials of the firewalls in the named device groups (None = every device group), from a Panorama config backup."""
    import xml.etree.ElementTree as ET
    root = backup if isinstance(backup, ET.Element) else load_config(backup)
    if root is None:
        return []
    out: list[str] = []
    for dg in root.findall("./devices/entry/device-group/entry"):
        if groups is not None and dg.get("name") not in groups:
            continue
        out += [d.get("name") for d in dg.findall("./devices/entry") if d.get("name") and d.get("name") not in out]
    return out


def describe(lock: dict) -> str:
    where = f" on firewall {lock['where']}" if lock.get("where") else ""
    com = f" ({lock['comment']})" if lock.get("comment") else ""
    if lock.get("created_ct"):
        since = lock["created_ct"]
    else:  # device clock unknown: say so rather than guess a zone
        since = f"{lock['created']} (device clock, zone unknown)" if lock.get("created") else "?"
    return f"{lock['kind']} lock{where} held by {lock['admin'] or '?'} since {since}{com}"


def foreign(locks: list[dict], session: str) -> tuple[list[dict], list[dict]]:
    """Split locks into (held by someone else, PAAT locks left behind by an earlier run)."""
    others, stale = [], []
    for lk in locks:
        if (lk.get("comment") or "").startswith(PAAT_COMMENT) and not lk.get("where"):
            # The PAAT lock file is held, so no other PAAT run is active: a PAAT device lock is left over.
            stale.append(lk)
        else:
            others.append(lk)
    return others, stale


def touch_paat(profile, target: str, session: str) -> None:
    """Keep the PAAT lock fresh while a long step (an OS install) runs; it expires LOCK_TTL after the last touch."""
    cur = paat_lock(profile, target)
    if cur and cur.get("session") == session:
        cur.pop("expired", None)
        cur["since"] = _now().isoformat(timespec="seconds")
        _lock_path(profile, target).write_text(json.dumps(cur), encoding="utf-8")


def blockers(profile, dev, target: str, session: str, serials: list[str] | None = None) -> list[str]:
    """Why a step that will not hold locks should still not run now: another administrator's device locks, or another
    PAAT session's unexpired lock on this target. Empty = clear."""
    out: list[str] = []
    cur = paat_lock(profile, target)
    if cur and not cur["expired"] and cur.get("session") != session:
        out.append(f"PAAT lock on {target} is held by {cur.get('actor')} for {cur.get('action')} of session {cur.get('session')}")
    locks = device_locks(dev, serials)
    if locks is not None:
        others, _ = foreign(locks, session)
        out += [describe(lk) for lk in others]
    return out


def acquire(profile, dev, s: dict, actor: str, action: str, audit_extra: dict | None = None) -> dict:
    """Take the PAAT lock and the device's config + commit locks. Returns ``info`` (keep it to ``release``).

    ``s`` needs target (the PAAT lock name), id (session), cr, target_type, and optionally ``lock_serials``: managed
    firewalls whose commit locks also count (default for a Panorama push: the serials its push plan names).
    Raises LockBusy with nothing held.
    """
    target, sid = s["target"], s["id"]
    extra = audit_extra or {}
    rec = {"session": sid, "actor": actor, "action": action, "since": _now().isoformat(timespec="seconds"),
           "cr": s.get("cr", "")}
    _take_paat(profile, target, rec)
    taken: list[str] = []
    info: dict[str, Any] = {"paat": True, "device": [], "released": [], "relock": lambda: None, "target": target,
                            "session": sid, "actor": actor, "action": action, "cr": s.get("cr", ""), "audit": extra}
    try:
        if "lock_serials" in s:
            serials = list(s["lock_serials"] or [])
        else:
            serials = push_serials(s) if s.get("target_type") == "panorama" else None
        locks = device_locks(dev, serials)
        if locks is not None:
            others, stale = foreign(locks, sid)
            if others:
                raise LockBusy("another administrator holds a lock: " + "; ".join(describe(lk) for lk in others)
                               + ". Nothing was written; ask them to finish or release it.")
            for lk in stale:
                try:
                    dev.release_lock(lk["kind"])
                except Exception as exc:  # noqa: BLE001
                    raise LockBusy(f"a PAAT lock left by an earlier session could not be released: {describe(lk)}: {exc}")
                _audit(profile, action="lock-stale-released", result="ok", target=target, session=sid, actor=actor,
                       detail=describe(lk), **extra)
            comment = f"{PAAT_COMMENT}{sid} {s.get('cr', '')} {actor}"[:200]
            for kind in ("config", "commit"):
                try:
                    dev.take_lock(kind, comment)
                except Exception as exc:  # noqa: BLE001
                    raise LockBusy(f"could not take the {kind} lock on {target}: {exc}")
                taken.append(kind)
            info["device"] = list(taken)

            def relock() -> None:
                """A commit releases the committer's config and commit locks. Take them again before commit-all."""
                for kind in taken:
                    try:
                        dev.take_lock(kind, comment)
                    except Exception as exc:  # noqa: BLE001
                        if "already" not in str(exc).lower():
                            _audit(profile, action="lock-retake-failed", result="failed", target=target, session=sid,
                                   actor=actor, detail=f"{kind} lock: {exc}", **extra)
                            continue
                _audit(profile, action="lock-retake", result="ok", target=target, session=sid, actor=actor,
                       detail=f"{action}: device {', '.join(taken)} locks after the commit", **extra)
            info["relock"] = relock
        _audit(profile, action="lock-take", result="ok", target=target, session=sid, actor=actor, cr=s.get("cr"),
               detail=f"{action}: PAAT lock" + (f" + device {', '.join(taken)} locks" if taken else ""), **extra)
    except BaseException:
        info["device"] = taken
        release(profile, dev, info, quiet=True)
        raise
    return info


def release(profile, dev, info: dict, quiet: bool = False) -> dict:
    """Release what ``acquire`` took. A lock the commit already released counts as released."""
    target, sid, actor, action, extra = info["target"], info["session"], info["actor"], info["action"], info.get("audit") or {}
    for kind in reversed(list(info.get("device") or [])):
        try:
            dev.release_lock(kind)
            info["released"].append(kind)
        except Exception as exc:  # noqa: BLE001
            if "not currently" in str(exc).lower():  # the commit already released it
                info["released"].append(kind)
                continue
            _audit(profile, action="lock-release-failed", result="failed", target=target, session=sid, actor=actor,
                   detail=f"{kind} lock: {exc}", **extra)
    _release_paat(profile, target, sid)
    if not quiet:
        _audit(profile, action="lock-release", result="ok", target=target, session=sid, actor=actor, cr=info.get("cr"),
               detail=f"{action}: PAAT lock" + (f" + device {', '.join(info['released'])} locks" if info["released"] else ""), **extra)
    return info


@contextmanager
def hold(profile, dev, s: dict, actor: str, action: str) -> Iterator[dict]:
    """Hold the PAAT lock and the device's config + commit locks for the duration of apply / rollback."""
    info = acquire(profile, dev, s, actor, action)
    try:
        yield info
    finally:
        release(profile, dev, info)


class OpLocks:
    """The lock calls of ``pusher.XapiDevice`` over any object with ``op(cmd) -> <response>`` (the upgrade wizard's devices).

    A device built with a firewall serial is reached through its Panorama (``target=<serial>``), so these calls then act
    on that firewall.
    """

    def __init__(self, dev):
        self.dev = dev

    def _result(self, cmd: str):
        resp = self.dev.op(cmd)
        return resp.find("result") if resp is not None else None

    def clock(self):
        try:
            res = self._result("<show><clock></clock></show>")
            return clock_offset("".join(res.itertext()) if res is not None else "")
        except Exception:  # noqa: BLE001
            return None

    def locks(self) -> list[dict]:
        out = []
        clk = self.clock()
        for kind in ("config", "commit"):
            tag = f"{kind}-locks"
            try:
                res = self._result(f"<show><{tag}></{tag}></show>")
            except Exception as exc:  # noqa: BLE001  a firewall wants <vsys>all</vsys>; Panorama takes none
                if "vsys" not in str(exc).lower():
                    raise
                res = self._result(f"<show><{tag}><vsys>all</vsys></{tag}></show>")
            out += parse_locks(res, kind, "", clk)
        return out

    def take_lock(self, kind: str, comment: str) -> None:
        from xml.sax.saxutils import escape
        self.dev.op(f"<request><{kind}-lock><add><comment>{escape(comment)}</comment></add></{kind}-lock></request>")

    def release_lock(self, kind: str) -> None:
        self.dev.op(f"<request><{kind}-lock><remove></remove></{kind}-lock></request>")


# ---------------------------------------------------------------- change windows
#
# Optional per customer (profile key ``change_windows``; a server override file wins):
#
#   change_windows:
#     mode: block            # block (default) or warn
#     timezone: America/Chicago
#     windows:
#       - days: [mon, tue, wed, thu]
#         start: "22:00"
#         end: "05:00"       # an end at or before the start runs into the next morning
#
# No windows = no restriction (only the "CR approved and I am inside its window" checkbox, as before).
# Outside a window: ``warn`` lets the push go ahead and records it; ``block`` refuses prepare and apply unless a
# platform admin overrides with a reason. Rollback is never blocked (backing a change out must always be possible),
# but a rollback outside the window is recorded too. Every outside-window action writes an audit line.

DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
_HHMM = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")


def _minutes(v: str) -> int:
    m = _HHMM.match(str(v).strip())
    if not m:
        raise ValueError(f"change window time {v!r} must be HH:MM (24 h)")
    return int(m.group(1)) * 60 + int(m.group(2))


def parse_windows(raw: Any) -> dict:
    """Validate the profile block. Returns {mode, timezone, windows:[{days, start, end}]} (windows may be empty)."""
    if not raw:
        return {"mode": "block", "timezone": "America/Chicago", "windows": []}
    if not isinstance(raw, dict):
        raise ValueError("change_windows must be a mapping with mode / timezone / windows")
    mode = str(raw.get("mode") or "block").strip().lower()
    if mode not in ("block", "warn"):
        raise ValueError("change_windows.mode must be block or warn")
    tz = str(raw.get("timezone") or "America/Chicago")
    from zoneinfo import ZoneInfo
    ZoneInfo(tz)
    out = []
    for w in raw.get("windows") or []:
        days = [str(d).strip().lower()[:3] for d in (w.get("days") or DAYS)]
        bad = [d for d in days if d not in DAYS]
        if bad:
            raise ValueError(f"change window day(s) {bad} not one of {DAYS}")
        _minutes(w.get("start", "")), _minutes(w.get("end", ""))
        out.append({"days": days, "start": str(w["start"]).strip(), "end": str(w["end"]).strip()})
    return {"mode": mode, "timezone": tz, "windows": out}


def describe_windows(cfg: dict) -> str:
    if not cfg.get("windows"):
        return "no change windows set"
    tz = "CT" if cfg["timezone"] == "America/Chicago" else cfg["timezone"]
    return "; ".join(f"{', '.join(d.capitalize() for d in w['days'])} {w['start']}-{w['end']}" for w in cfg["windows"]) + f" ({tz})"


def window_status(profile, at: datetime | None = None) -> dict:
    """{configured, inside, mode, summary, window (the one we are in), next (ISO start of the next window)}."""
    from zoneinfo import ZoneInfo
    cfg = getattr(profile, "change_windows", None) or parse_windows(None)
    if not cfg.get("windows"):
        return {"configured": False, "inside": True, "mode": cfg.get("mode", "block"), "summary": describe_windows(cfg)}
    tz = ZoneInfo(cfg["timezone"])
    t = (at or _now()).astimezone(tz)
    inside, which, nxt = False, "", None
    for w in cfg["windows"]:
        s, e = _minutes(w["start"]), _minutes(w["end"])
        length = (e - s) % 1440 or 1440
        for back in (0, 1):  # a window that started yesterday may still be open
            day = (t - timedelta(days=back)).replace(hour=0, minute=0, second=0, microsecond=0)
            if DAYS[day.weekday()] not in w["days"]:
                continue
            start = day + timedelta(minutes=s)
            if start <= t < start + timedelta(minutes=length):
                inside, which = True, f"{DAYS[day.weekday()].capitalize()} {w['start']}-{w['end']}"
        for ahead in range(0, 8):
            day = (t + timedelta(days=ahead)).replace(hour=0, minute=0, second=0, microsecond=0)
            start = day + timedelta(minutes=s)
            if DAYS[day.weekday()] in w["days"] and start > t and (nxt is None or start < nxt):
                nxt = start
    return {"configured": True, "inside": inside, "mode": cfg["mode"], "summary": describe_windows(cfg),
            "window": which, "next": nxt.isoformat(timespec="minutes") if nxt else "", "checked_at": t.isoformat(timespec="minutes")}


class WindowClosed(Exception):
    """Outside the customer's change window and no valid override."""


def window_gate(profile, *, action: str, actor: str, session: str = "", cr: str = "", target: str = "",
                override_reason: str = "", is_admin: bool = False) -> dict:
    """Check the window for prepare / apply / rollback. Returns the record to keep on the session; raises WindowClosed."""
    st = window_status(profile)
    rec = {"action": action, **st}
    if not st["configured"] or st["inside"]:
        return rec
    reason = (override_reason or "").strip()
    base = dict(actor=actor, session=session, cr=cr, target=target)
    where = f"outside the change window ({st['summary']}; next opens {st['next'] or '?'})"
    if action == "rollback":
        rec["outside"] = "rollback is always allowed"
        _audit(profile, action="window-outside", result="allowed", detail=f"rollback {where}", **base)
        return rec
    if st["mode"] == "warn":
        rec["outside"] = "warn"
        rec["reason"] = reason
        _audit(profile, action="window-outside", result="warned", detail=f"{action} {where}" + (f"; reason: {reason}" if reason else ""), **base)
        return rec
    if not is_admin:
        _audit(profile, action="window-outside", result="refused", detail=f"{action} {where}", **base)
        raise WindowClosed(f"{action.capitalize()} refused: {where}. Only a platform admin can override, with a reason.")
    if len(reason) < 5:
        _audit(profile, action="window-outside", result="refused", detail=f"{action} {where}; override without a reason", **base)
        raise WindowClosed(f"{action.capitalize()} refused: {where}. A platform admin override needs a reason.")
    rec.update(outside="override", override_by=actor, reason=reason)
    _audit(profile, action="window-override", result="ok", detail=f"{action} {where}; reason: {reason}"[:500], **base)
    return rec


# ---------------------------------------------------------------- config snapshots (rollback point, preview diff)

_SEG = re.compile(r"([^/\[]+)((?:\[[^\]]*\])*)")
_PRED_NAME = re.compile(r"\[@name='([^']*)'\]")
_PRED_TEXT = re.compile(r"\[text\(\)='([^']*)'\]")


def find_node(root, xpath: str):
    """Element at a PAN-OS config xpath (/config/..., entry[@name='x'], member[text()='y']) in a parsed config, or None."""
    parts = _SEG.findall((xpath or "").strip("/"))
    if not parts or parts[0][0] != "config" or root.tag != "config":
        return None
    cur = root
    for tag, preds in parts[1:]:
        name = _PRED_NAME.search(preds)
        text = _PRED_TEXT.search(preds)
        nxt = None
        for c in cur:
            if c.tag != tag:
                continue
            if name and c.get("name") != name.group(1):
                continue
            if text and (c.text or "").strip() != text.group(1):
                continue
            nxt = c
            break
        if nxt is None:
            return None
        cur = nxt
    return cur


def load_config(path) -> Any:
    """Parse a backed-up config (defusedxml). None if unreadable."""
    from defusedxml.ElementTree import parse
    try:
        return parse(str(path)).getroot()
    except Exception:  # noqa: BLE001
        return None


# ---------------------------------------------------------------- side-by-side preview (running vs candidate)

PREVIEW_MAX_LINES = 160


def _pretty(el) -> str:
    import copy
    import xml.etree.ElementTree as ET
    if el is None:
        return ""
    c = copy.deepcopy(el)
    ET.indent(c, space="  ")
    return ET.tostring(c, encoding="unicode").strip()


def _merge(dst, src) -> None:
    """PAN-OS ``set`` semantics: merge ``src``'s children into ``dst`` (member lists add, named entries merge)."""
    import copy
    for k, v in src.attrib.items():
        dst.set(k, v)
    if not len(src):
        if (src.text or "").strip():
            dst.text = src.text
        return
    for c in src:
        if c.tag == "member":
            if not any(x.tag == "member" and (x.text or "").strip() == (c.text or "").strip() for x in dst):
                dst.append(copy.deepcopy(c))
            continue
        match = next((x for x in dst if x.tag == c.tag and x.get("name") == c.get("name")), None)
        if match is None:
            dst.append(copy.deepcopy(c))
        else:
            _merge(match, c)


def _where(xpath: str) -> str:
    m = re.search(r"device-group/entry\[@name='([^']*)'\]", xpath)
    if m:
        return f"device group {m.group(1)}"
    m = re.search(r"vsys/entry\[@name='([^']*)'\]", xpath)
    if m:
        return m.group(1)
    return "shared" if "/shared" in xpath else ""


def preview_op(root, op: dict) -> dict:
    """{title, where, running, candidate} for one planned write, read against the running config backed up at prepare."""
    import copy
    import xml.etree.ElementTree as ET
    xp = op.get("xpath") or ""
    action = op.get("op") or ("delete" if not op.get("element") else "set")
    title = f"{op.get('kind', 'item')} {op.get('name', '')}".strip()
    out = {"title": title, "action": action, "where": _where(xp)}
    if action == "delete":
        node = find_node(root, xp)
        out.update(running=_pretty(node) or "(not in the running config)", candidate="(deleted)")
        return out
    if action == "move":
        parent_xp, _, last = xp.rpartition("/")
        parent = find_node(root, parent_xp)
        names = [c.get("name") for c in (parent if parent is not None else [])]
        nm = (re.search(r"@name='([^']*)'", last) or [None, ""])[1]
        pos = f"position {names.index(nm) + 1} of {len(names)}" if nm in names else "(new rule)"
        out.update(running=f"rule {nm}: {pos}", candidate=f"rule {nm}: moved {op.get('where') or 'before'} {op.get('dst') or ''}".strip())
        return out
    try:
        el = ET.fromstring(op["element"])
    except ET.ParseError:
        out.update(running="", candidate=op.get("element", ""))
        return out
    parent = find_node(root, xp)
    if el.tag != "member" and el.get("name") is not None:
        node = None if parent is None else next((c for c in parent if c.tag == el.tag and c.get("name") == el.get("name")), None)
        cand = copy.deepcopy(node) if node is not None else ET.Element(el.tag, el.attrib)
        _merge(cand, el)
        out.update(running=_pretty(node) or "(new: not in the running config)", candidate=_pretty(cand))
        return out
    # a member, a description, or another unnamed leaf: show the list / entry it changes
    tag = re.sub(r"\[.*$", "", xp.rstrip("/").rsplit("/", 1)[-1]) or "node"
    cand = copy.deepcopy(parent) if parent is not None else ET.Element(tag)
    wrapper = ET.Element(cand.tag)
    wrapper.append(el)
    _merge(cand, wrapper)
    out.update(running=_pretty(parent) or "(new: not in the running config)", candidate=_pretty(cand))
    return out


def side_by_side(running: str, candidate: str) -> list[tuple[str, str, str]]:
    """Rows (left, right, kind) with kind in same / del / add / chg, for a two-column view."""
    import difflib
    a, b = running.splitlines(), candidate.splitlines()
    rows: list[tuple[str, str, str]] = []
    if len(a) == 1 and a[0].startswith("("):  # "(new: ...)": everything on the right is added
        rows = [(a[0] if i == 0 else "", line, "add") for i, line in enumerate(b)]
        return rows[:PREVIEW_MAX_LINES]
    if len(b) == 1 and b[0].startswith("("):  # "(deleted)": everything on the left goes
        rows = [(line, b[0] if i == 0 else "", "del") for i, line in enumerate(a)]
        return rows[:PREVIEW_MAX_LINES]
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if tag == "equal":
            rows += [(a[i], b[j], "same") for i, j in zip(range(i1, i2), range(j1, j2))]
        elif tag == "delete":
            rows += [(a[i], "", "del") for i in range(i1, i2)]
        elif tag == "insert":
            rows += [("", b[j], "add") for j in range(j1, j2)]
        else:
            n = max(i2 - i1, j2 - j1)
            for k in range(n):
                rows.append((a[i1 + k] if i1 + k < i2 else "", b[j1 + k] if j1 + k < j2 else "", "chg"))
    return rows[:PREVIEW_MAX_LINES]


def build_preview(backup_path, ops: list[dict]) -> list[dict]:
    """Side-by-side preview for every planned write (running at prepare vs the candidate after this change)."""
    root = load_config(backup_path)
    if root is None:
        return []
    out = []
    for op in ops:
        p = preview_op(root, op)
        p["rows"] = side_by_side(p.pop("running"), p.pop("candidate"))
        out.append(p)
    return out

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
_SERIAL = re.compile(r"<entry name=\"([0-9A-Za-z]{6,})\"")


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

def parse_locks(res, kind: str, where: str = "") -> list[dict]:
    """``show config-locks`` / ``show commit-locks`` result element -> [{kind, admin, scope, created, comment, where}]."""
    out = []
    if res is None:
        return out
    for e in res.iter("entry"):
        out.append({"kind": kind, "admin": e.get("name") or "", "scope": (e.findtext("name") or "").strip(),
                    "created": (e.findtext("created") or "").strip(), "comment": (e.findtext("comment") or "").strip(),
                    "where": where})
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


_DG = re.compile(r"<device-group><entry name=\"([^\"]+)\">(.*?)</entry></device-group>", re.S)


def push_serials(s: dict) -> list[str]:
    """Firewall serials a Panorama push session will commit-all to.

    A step limited to serials names them. A step that pushes a device group "to all members" names none, so the
    members are read from the Panorama config backed up at prepare (``device-group/entry/devices/entry``).
    """
    seen: list[str] = []
    all_members: list[str] = []
    for p in s.get("push_plan") or []:
        cmd = p.get("cmd") or ""
        found = _SERIAL.findall(cmd)
        for sn in found:
            if sn not in seen:
                seen.append(sn)
        m = _DG.search(cmd)
        if m and not found:
            all_members.append(m.group(1))
    if all_members and s.get("backup"):
        for sn in _dg_members(Path(s["backup"]), all_members):
            if sn not in seen:
                seen.append(sn)
    return seen


def _dg_members(backup: Path, groups: list[str]) -> list[str]:
    import xml.etree.ElementTree as ET
    try:
        root = ET.parse(str(backup)).getroot()
    except (OSError, ET.ParseError):
        return []
    out: list[str] = []
    for dg in root.findall("./devices/entry/device-group/entry"):
        if dg.get("name") in groups:
            out += [d.get("name") for d in dg.findall("./devices/entry") if d.get("name")]
    return out


def describe(lock: dict) -> str:
    where = f" on firewall {lock['where']}" if lock.get("where") else ""
    com = f" ({lock['comment']})" if lock.get("comment") else ""
    return f"{lock['kind']} lock{where} held by {lock['admin'] or '?'} since {lock.get('created') or '?'}{com}"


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


@contextmanager
def hold(profile, dev, s: dict, actor: str, action: str) -> Iterator[dict]:
    """Hold the PAAT lock and the device's config + commit locks for the duration of apply / rollback."""
    target, sid = s["target"], s["id"]
    rec = {"session": sid, "actor": actor, "action": action, "since": _now().isoformat(timespec="seconds"),
           "cr": s.get("cr", "")}
    _take_paat(profile, target, rec)
    taken: list[str] = []
    info: dict[str, Any] = {"paat": True, "device": [], "released": [], "relock": lambda: None}
    try:
        locks = device_locks(dev, push_serials(s) if s.get("target_type") == "panorama" else None)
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
                _audit(profile, action="lock-stale-released", result="ok", target=target, session=sid, actor=actor, detail=describe(lk))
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
                                   actor=actor, detail=f"{kind} lock: {exc}")
                            continue
                _audit(profile, action="lock-retake", result="ok", target=target, session=sid, actor=actor,
                       detail=f"{action}: device {', '.join(taken)} locks after the commit")
            info["relock"] = relock
        _audit(profile, action="lock-take", result="ok", target=target, session=sid, actor=actor, cr=s.get("cr"),
               detail=f"{action}: PAAT lock" + (f" + device {', '.join(taken)} locks" if taken else ""))
        yield info
    finally:
        for kind in reversed(taken):
            try:
                dev.release_lock(kind)
                info["released"].append(kind)
            except Exception as exc:  # noqa: BLE001
                if "not currently" in str(exc).lower():  # the commit already released it
                    info["released"].append(kind)
                    continue
                _audit(profile, action="lock-release-failed", result="failed", target=target, session=sid, actor=actor,
                       detail=f"{kind} lock: {exc}")
        _release_paat(profile, target, sid)
        _audit(profile, action="lock-release", result="ok", target=target, session=sid, actor=actor, cr=s.get("cr"),
               detail=f"{action}: PAAT lock" + (f" + device {', '.join(info['released'])} locks" if info["released"] else ""))

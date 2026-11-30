import datetime as _dt
import re

UTC = _dt.timezone.utc


def now() -> _dt.datetime:
    return _dt.datetime.now(UTC)


def now_iso() -> str:
    return now().isoformat(timespec="seconds")


def parse_iso(s: str | None) -> _dt.datetime | None:
    if not s:
        return None
    d = _dt.datetime.fromisoformat(s)
    return d if d.tzinfo else d.replace(tzinfo=UTC)


_SAFE = re.compile(r"[^A-Za-z0-9_.-]+")


def object_name(prefix: str, label: str, when: _dt.datetime | None = None, version: int | None = None, maxlen: int = 31) -> str:
    """Device-safe, versioned object name like acr-www-20261130-v12 (date issued + ACR version id).
    31 characters fits every supported device (FortiGate 35, PAN-OS 63, IOS XE trustpoints 64)."""
    when = when or now()
    stamp = when.strftime("%Y%m%d") + (f"-v{version}" if version is not None else when.strftime("-%H%M"))
    base = _SAFE.sub("-", label).strip("-").lower() or "cert"
    room = maxlen - len(prefix) - len(stamp) - 2
    return f"{prefix}-{base[:max(room, 1)]}-{stamp}"

"""Show times in each user's time zone without touching the server clock.

MMIT stores server-made timestamps as server-local wall time (db.now()). This module:
  - picks the display zone: the user's choice (users.tz), else the site default (setting display_tz), else America/Chicago;
  - rewrites timestamps in HTML text (not in attributes, <script>, <style>, <pre>, <code>, <textarea> or any element marked
    data-raw) from server time to the display zone, keeping the same format;
  - converts datetime-local form values (start / end) both ways: page shows them in the user's zone, and what the user types is
    saved as server time. MIR forms are left alone (their fields are labelled ET by design).
Dates without a time, CSV/JSON/API output and the database are unchanged (server time)."""
from __future__ import annotations
import contextvars, datetime as dt, os, re, time
from urllib.parse import parse_qsl, urlencode
from zoneinfo import ZoneInfo, available_timezones

DEFAULT_TZ = "America/Chicago"
CURRENT = contextvars.ContextVar("mmit_display_tz", default=None)
_cache: dict = {}
COMMON = ["America/New_York", "America/Chicago", "America/Denver", "America/Phoenix", "America/Los_Angeles", "America/Anchorage",
          "Pacific/Honolulu", "UTC", "Europe/London", "Europe/Berlin", "Asia/Kolkata", "Asia/Tokyo", "Australia/Sydney"]

def server_tz_name() -> str:
    name = os.environ.get("TZ") or ""
    if not name:
        try: name = open("/etc/timezone").read().strip()
        except OSError:
            rp = os.path.realpath("/etc/localtime"); name = rp.split("zoneinfo/", 1)[1] if "zoneinfo/" in rp else ""
    return name or "UTC"

def valid(name) -> bool:
    try: ZoneInfo(str(name)); return bool(name)
    except Exception: return False

def all_zones():
    return sorted(z for z in available_timezones() if "/" in z and not z.startswith(("Etc/", "SystemV/", "posix/", "right/"))) + ["UTC"]

def _db_tz(uid):
    from .db import conn
    with conn() as c:
        site = c.execute("SELECT v FROM settings WHERE k='display_tz'").fetchone()
        utz = None
        if uid:
            try: utz = c.execute("SELECT tz FROM users WHERE id=?", (uid,)).fetchone()
            except Exception: utz = None
    for v in ((utz[0] if utz else None), (site[0] if site else None), DEFAULT_TZ):
        if v and valid(v): return v
    return DEFAULT_TZ

def tz_for(uid) -> str:
    k = uid or 0; hit = _cache.get(k)
    if hit and time.time() - hit[1] < 30: return hit[0]
    z = _db_tz(uid); _cache[k] = (z, time.time()); return z

def forget(uid=None):
    _cache.clear() if uid is None else _cache.pop(uid, None)

def current() -> str:
    return CURRENT.get() or tz_for(None)

def label(name=None) -> str:
    name = name or current()
    abbr = dt.datetime.now(ZoneInfo(name)).tzname() or ""
    return f"{name} ({abbr})" if abbr and abbr != name else name

def same_as_server(name) -> bool:
    if name == server_tz_name(): return True
    now = time.time()
    try:
        z = ZoneInfo(name)
        # same offset now and in six months -> same rules for display purposes
        return all(dt.datetime.fromtimestamp(t).astimezone().utcoffset() == dt.datetime.fromtimestamp(t, z).utcoffset() for t in (now, now + 182 * 86400))
    except Exception:
        return True

TS = re.compile(r"(?<![\w-])(\d{4}-\d{2}-\d{2})([ T])(\d{2}:\d{2})(:\d{2})?(\.\d+)?(Z|[+-]\d{2}:?\d{2})?(?![\d:])")

def to_display(m: re.Match, z: ZoneInfo) -> str:
    d, sep, hm, sec, frac, off = m.groups()
    try:
        base = dt.datetime.fromisoformat(f"{d}T{hm}{sec or ':00'}")
        if off:
            o = "+00:00" if off == "Z" else (off if ":" in off else off[:3] + ":" + off[3:])
            aware = base.replace(tzinfo=dt.datetime.fromisoformat("2000-01-01T00:00" + o).tzinfo)
        else:
            aware = base.astimezone()          # naive = server local time
        loc = aware.astimezone(z)
    except Exception:
        return m.group(0)
    out = loc.strftime(f"%Y-%m-%d{sep}%H:%M") + (loc.strftime(":%S") if sec else "") + (frac or "")
    return out

def to_server_local(value: str, name: str) -> str:
    """'YYYY-MM-DDTHH:MM' typed in the user's zone -> same format in server time."""
    try:
        loc = dt.datetime.fromisoformat(value).replace(tzinfo=ZoneInfo(name))
        return loc.astimezone().replace(tzinfo=None).strftime("%Y-%m-%dT%H:%M")
    except Exception:
        return value

def server_to_input(value: str, name: str) -> str:
    try:
        return dt.datetime.fromisoformat(value).astimezone(ZoneInfo(name)).strftime("%Y-%m-%dT%H:%M")
    except Exception:
        return value

SKIP = {"script", "style", "pre", "code", "textarea"}
TAG = re.compile(r"(<!--.*?-->|<[^>]*>)", re.S)
TNAME = re.compile(r"<\s*(/?)\s*([a-zA-Z0-9]+)")
DTL = re.compile(r'(<input\b[^>]*type="datetime-local"[^>]*value=")(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})(")', re.I)
DTL2 = re.compile(r'(<input\b[^>]*value=")(\d{4}-\d{2}-\d{2}T\d{2}:\d{2})("[^>]*type="datetime-local")', re.I)

def rewrite_html(html: str, name: str) -> str:
    z = ZoneInfo(name)
    parts = TAG.split(html)
    skip_tag, depth, out = None, 0, []
    for p in parts:
        if not p: continue
        if p.startswith("<"):
            m = TNAME.match(p)
            if m and not p.startswith("<!--"):
                closing, tag = m.group(1) == "/", m.group(2).lower()
                if skip_tag:
                    if tag == skip_tag: depth += -1 if closing else (0 if p.endswith("/>") else 1)
                    if depth <= 0: skip_tag = None
                elif not closing and (tag in SKIP or " data-raw" in p) and not p.endswith("/>") and tag not in ("input", "br", "img"):
                    skip_tag, depth = tag, 1
                if tag == "input" and "datetime-local" in p:
                    p = DTL.sub(lambda x: x.group(1) + server_to_input(x.group(2), name) + x.group(3), p)
                    p = DTL2.sub(lambda x: x.group(1) + server_to_input(x.group(2), name) + x.group(3), p)
            out.append(p); continue
        out.append(p if skip_tag else TS.sub(lambda m: to_display(m, z), p))
    return "".join(out)

FORM_FIELDS = ("start", "end")
NO_FORM_PATHS = ("/mir",)
DTLV = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$")

class DisplayTZMiddleware:
    """Pure ASGI: needs scope['session'] (put it inside SessionMiddleware)."""
    def __init__(self, app): self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http": return await self.app(scope, receive, send)
        try: uid = (scope.get("session") or {}).get("uid")
        except Exception: uid = None
        try: name = tz_for(uid)
        except Exception: name = DEFAULT_TZ
        token = CURRENT.set(name)
        try:
            if same_as_server(name): return await self.app(scope, receive, send)
            hdrs = dict(scope.get("headers") or [])
            ctype = hdrs.get(b"content-type", b"").decode("latin-1").lower()
            if scope["method"] == "POST" and ctype.startswith("application/x-www-form-urlencoded") and not scope["path"].startswith(NO_FORM_PATHS):
                body, more = b"", True
                while more:
                    msg = await receive(); body += msg.get("body", b""); more = msg.get("more_body", False)
                pairs = parse_qsl(body.decode("utf-8", "replace"), keep_blank_values=True)
                if any(k in FORM_FIELDS and DTLV.match(v) for k, v in pairs):
                    body = urlencode([(k, to_server_local(v, name) if k in FORM_FIELDS and DTLV.match(v) else v) for k, v in pairs]).encode()
                    scope = dict(scope, headers=[(k, v) for k, v in scope["headers"] if k != b"content-length"] + [(b"content-length", str(len(body)).encode())])
                sent = [False]
                async def receive2():
                    if not sent[0]: sent[0] = True; return {"type": "http.request", "body": body, "more_body": False}
                    return await receive()
                receive = receive2
            state = {"html": False, "start": None, "chunks": []}
            async def send2(msg):
                if msg["type"] == "http.response.start":
                    h = dict(msg.get("headers") or [])
                    ct = h.get(b"content-type", b"").decode("latin-1").lower()
                    if ct.startswith("text/html"):
                        state["html"] = True; state["start"] = msg; return
                    return await send(msg)
                if msg["type"] == "http.response.body" and state["html"]:
                    state["chunks"].append(msg.get("body", b""))
                    if msg.get("more_body"): return
                    raw = b"".join(state["chunks"])
                    try: raw = rewrite_html(raw.decode("utf-8"), name).encode("utf-8")
                    except Exception: pass
                    st = state["start"]
                    st = dict(st, headers=[(k, v) for k, v in st.get("headers", []) if k != b"content-length"] + [(b"content-length", str(len(raw)).encode())])
                    await send(st); return await send({"type": "http.response.body", "body": raw, "more_body": False})
                return await send(msg)
            return await self.app(scope, receive, send2)
        finally:
            CURRENT.reset(token)

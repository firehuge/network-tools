"""Append-only, hash-chained audit log. Each row's hash covers the previous row's hash, so editing or
removing a row breaks the chain; `verify()` reports the first broken row. Never put secrets in detail."""
import hashlib
import json

from .util import now_iso

GENESIS = "0" * 64


def _digest(prev, ts, actor, action, subject, detail):
    body = json.dumps([prev, ts, actor, action, subject, detail], separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(body.encode()).hexdigest()


def record(db, actor: str, action: str, subject: str = "", detail: dict | None = None) -> int:
    detail_s = json.dumps(detail or {}, sort_keys=True, default=str)
    with db.tx():
        last = db.q("SELECT hash FROM audit ORDER BY id DESC LIMIT 1", one=True)
        prev = last["hash"] if last else GENESIS
        ts = now_iso()
        h = _digest(prev, ts, actor, action, subject, detail_s)
        return db.ex("INSERT INTO audit(ts,actor,action,subject,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?)",
                     (ts, actor, action, subject, detail_s, prev, h))


def verify(db) -> dict:
    prev = GENESIS
    n = 0
    for r in db.q("SELECT * FROM audit ORDER BY id"):
        if r["prev_hash"] != prev or _digest(prev, r["ts"], r["actor"], r["action"], r["subject"], r["detail"]) != r["hash"]:
            return {"ok": False, "rows": n, "broken_at": r["id"]}
        prev = r["hash"]
        n += 1
    return {"ok": True, "rows": n, "head": prev}

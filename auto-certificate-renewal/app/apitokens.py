"""Scoped, read-only API tokens for the optional monitoring/integration API (SolarWinds, ScienceLogic, Prometheus, ServiceNow ...).

  * Off by default (settings_kv monitor_api=off): every monitor endpoint answers 404 until an admin turns it on.
  * Scopes: read:certs (certificates, CMDB export) and read:metrics (metrics, health). The summary accepts either. Nothing can write.
  * A token looks like acrm_<id>_<secret>, is shown ONCE when created, and only its SHA-256 is stored (the secret is 256 random bits,
    so a plain hash is enough). Tokens expire (default 90 days, at most 2 years), can be revoked, can be limited to source networks,
    and record last-used time, source IP and use count.
  * Every use is audited (token name/id, scope, path, source IP, result); failures are audited too, rate-limited per IP.
  * Rate limit: 60 requests per minute per token by default (settings_kv monitor_rate_per_min); failed logins per IP are throttled harder.
The legacy ACR_API_TOKEN keeps working on the existing /api/* routes only; it never opens the monitor endpoints.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import secrets
import threading
import time
from datetime import timedelta

from . import audit, integ_db
from .util import now, now_iso, parse_iso

SCOPES = ("read:certs", "read:metrics")
DEFAULT_DAYS, MAX_DAYS = 90, 730
FAIL_LIMIT_PER_MIN = 20


class Denied(Exception):
    def __init__(self, status: int, message: str, headers: dict | None = None):
        super().__init__(message)
        self.status, self.message, self.headers = status, message, headers or {}


def _hash(tok: str) -> str:
    return hashlib.sha256(tok.encode()).hexdigest()


def _nets(items):
    out = []
    for x in items:
        out.append(ipaddress.ip_network(x.strip(), strict=False))
    return out


def ip_in(ip: str, cidrs) -> bool:
    try:
        a = ipaddress.ip_address((ip or "").split("%")[0])
    except ValueError:
        return False
    return any(a in n for n in _nets(cidrs))


class Tokens:
    _hits: dict = {}      # token id -> list of request times
    _fails: dict = {}     # ip -> list of failure times
    _audit_last: dict = {}
    _lock = threading.Lock()

    def __init__(self, svc):
        self.svc, self.db = svc, svc.db
        integ_db.ensure(self.db)

    # ------------------------------------------------------------ settings
    def enabled(self) -> bool:
        return self.svc.setting("monitor_api", "off") == "on"

    def set_enabled(self, actor: str, on: bool) -> None:
        self.svc.set_setting("monitor_api", "on" if on else "off", actor)

    def metrics_allowlist(self) -> list[str]:
        return [x for x in self.svc.setting("monitor_metrics_ip_allowlist", "").split(",") if x.strip()]

    def set_metrics_allowlist(self, actor: str, cidrs) -> list[str]:
        items = [x.strip() for x in (cidrs.split(",") if isinstance(cidrs, str) else cidrs) if x and x.strip()]
        _nets(items)  # validates
        self.svc.set_setting("monitor_metrics_ip_allowlist", ",".join(items), actor)
        return items

    def rate_per_min(self) -> int:
        try:
            return max(1, int(self.svc.setting("monitor_rate_per_min", "60")))
        except ValueError:
            return 60

    # ------------------------------------------------------------ lifecycle
    def create(self, actor: str, name: str, scopes, days: int = DEFAULT_DAYS, allowed_ips=None) -> dict:
        name = (name or "").strip()
        if not name or len(name) > 80:
            raise ValueError("a token needs a name (up to 80 characters), for example 'solarwinds-prod'")
        scopes = sorted(set(scopes))
        if not scopes or any(s not in SCOPES for s in scopes):
            raise ValueError(f"scopes must be from {SCOPES}")
        days = int(days)
        if not 1 <= days <= MAX_DAYS:
            raise ValueError(f"expiry must be 1 to {MAX_DAYS} days (tokens always expire)")
        ips = [x.strip() for x in (allowed_ips or []) if x.strip()]
        _nets(ips)
        prefix = secrets.token_hex(4)
        token = f"acrm_{prefix}_{secrets.token_urlsafe(32)}"
        exp = (now() + timedelta(days=days)).isoformat(timespec="seconds")
        tid = self.db.ex("INSERT INTO api_tokens(name,prefix,token_hash,scopes,allowed_ips,created,created_by,expires) VALUES(?,?,?,?,?,?,?,?)",
                         (name, prefix, _hash(token), json.dumps(scopes), json.dumps(ips), now_iso(), actor, exp))
        audit.record(self.db, actor, "monitor.token.create", name, {"id": tid, "scopes": scopes, "expires": exp, "allowed_ips": ips})
        return {"id": tid, "name": name, "token": token, "scopes": scopes, "expires": exp, "note": "shown once: copy it now"}

    def revoke(self, actor: str, ref) -> None:
        r = self.db.q("SELECT * FROM api_tokens WHERE id=? OR name=?", (ref if str(ref).isdigit() else -1, str(ref)), one=True)
        if not r:
            raise ValueError(f"no token {ref}")
        self.db.ex("UPDATE api_tokens SET revoked_at=?, revoked_by=? WHERE id=? AND revoked_at IS NULL", (now_iso(), actor, r["id"]))
        audit.record(self.db, actor, "monitor.token.revoke", r["name"], {"id": r["id"]})

    def list(self) -> list[dict]:
        out = []
        for r in self.db.q("SELECT * FROM api_tokens ORDER BY id DESC"):
            exp = parse_iso(r["expires"])
            state = "revoked" if r["revoked_at"] else "expired" if exp and exp < now() else "active"
            out.append({"id": r["id"], "name": r["name"], "prefix": f"acrm_{r['prefix']}_...", "scopes": json.loads(r["scopes"]), "allowed_ips": json.loads(r["allowed_ips"]),
                        "created": r["created"], "created_by": r["created_by"], "expires": r["expires"], "state": state, "last_used": r["last_used"],
                        "last_ip": r["last_ip"], "use_count": r["use_count"], "revoked_at": r["revoked_at"]})
        return out

    # ------------------------------------------------------------ use
    def _throttle(self, bucket: dict, key, limit: int, window: float = 60.0) -> int | None:
        """None if allowed, else seconds to wait. Records the hit."""
        t = time.monotonic()
        with self._lock:
            q = [x for x in bucket.get(key, []) if t - x < window]
            if len(q) >= limit:
                bucket[key] = q
                return max(1, int(window - (t - q[0])))
            q.append(t)
            bucket[key] = q
        return None

    def _fail_wait(self, ip: str) -> int | None:
        t = time.monotonic()
        with self._lock:
            q = [x for x in self._fails.get(ip, []) if t - x < 60]
            self._fails[ip] = q
            return max(1, int(60 - (t - q[0]))) if len(q) >= FAIL_LIMIT_PER_MIN else None

    def _record_fail(self, ip: str) -> None:
        with self._lock:
            self._fails.setdefault(ip, []).append(time.monotonic())

    def _audit_use(self, action: str, subject: str, detail: dict, throttle_key=None):
        if throttle_key is not None:  # failures: at most one audit row per 10 s per source, so a password-spraying client cannot flood the log
            t = time.monotonic()
            with self._lock:
                if t - self._audit_last.get(throttle_key, -99) < 10:
                    return
                self._audit_last[throttle_key] = t
        audit.record(self.db, "monitor-api", action, subject, detail)

    def authenticate(self, auth_header: str, scope_any, ip: str, path: str) -> dict:
        """Returns the token row for a valid request, else raises Denied. Always audits (success, and failures within the failure rate limit)."""
        if not self.enabled():
            raise Denied(404, "not found")  # off by default: the API does not announce itself
        wait = self._fail_wait(ip)
        if wait is not None:  # a failed-login flood from this address: refuse before doing any work
            raise Denied(429, "too many failed attempts, slow down", {"Retry-After": str(wait)})
        tok = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
        row, why = None, "missing or malformed bearer token"
        if tok.startswith("acrm_") and tok.count("_") >= 2:
            prefix = tok.split("_", 2)[1]
            cand = self.db.q("SELECT * FROM api_tokens WHERE prefix=?", (prefix,), one=True)
            if cand and hmac.compare_digest(_hash(tok), cand["token_hash"]):
                row, why = cand, ""
            else:
                why = "unknown token"
        if row:
            exp = parse_iso(row["expires"])
            if row["revoked_at"]:
                why = "token revoked"
            elif exp and exp < now():
                why = "token expired"
            elif json.loads(row["allowed_ips"]) and not ip_in(ip, json.loads(row["allowed_ips"])):
                why = "source address not allowed for this token"
            elif not set(json.loads(row["scopes"])) & set(scope_any):
                why = f"token lacks scope {' or '.join(scope_any)}"
            else:
                why = ""
        if why:
            self._record_fail(ip)
            self._audit_use("monitor.denied", row["name"] if row else "-", {"reason": why, "ip": ip, "path": path, "token_id": row["id"] if row else None}, throttle_key=(ip, why))
            raise Denied(403 if row and "scope" in why else 401, why)
        wait = self._throttle(self._hits, row["id"], self.rate_per_min())
        if wait is not None:
            self._audit_use("monitor.rate_limited", row["name"], {"ip": ip, "path": path, "token_id": row["id"]}, throttle_key=(ip, "rl", row["id"]))
            raise Denied(429, "rate limit exceeded", {"Retry-After": str(wait)})
        self.db.ex("UPDATE api_tokens SET last_used=?, last_ip=?, use_count=use_count+1 WHERE id=?", (now_iso(), ip, row["id"]))
        if not (path.endswith("/metrics") and self.svc.setting("monitor_audit_scrapes", "hourly") == "hourly" and not self._hourly_due(row["id"], ip)):
            audit.record(self.db, "monitor-api", "monitor.access", row["name"], {"token_id": row["id"], "path": path, "ip": ip})
        return row

    def _hourly_due(self, tid, ip) -> bool:
        t = time.monotonic()
        with self._lock:
            if t - self._audit_last.get(("scrape", tid, ip), -99999) < 3600:
                return False
            self._audit_last[("scrape", tid, ip)] = t
        return True

    def ip_allowed_for_metrics(self, ip: str) -> bool:
        al = self.metrics_allowlist()
        return bool(al) and self.enabled() and ip_in(ip, al)

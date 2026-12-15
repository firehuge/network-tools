"""ServiceNow REST Table API client for the ServiceNow integration (beta).

Small, dependency-free (httpx only) client for /api/now/table/<table>:
* Auth: HTTP Basic, or OAuth 2.0 client credentials (POST /oauth_token.do, token cached until shortly before expiry, refreshed
  once on a 401).
* Resilience: connect/read timeouts, retry with exponential backoff on 429 (honours Retry-After, capped) and 500/502/503/504 and on
  network errors; other 4xx fail at once. No redirects are followed (a redirect usually means a login page or a wrong URL).
* Paging: sysparm_limit + sysparm_offset, stops at the last short page or at X-Total-Count.
* Secrets never leave this module: errors carry the HTTP status and ServiceNow's own error message only, the configured password /
  client secret / token are scrubbed from any text that is kept, and the log line holds method, table and status.
* URL policy: https only. Plain http is accepted only for a loopback test mock when MMIT_SN_ALLOW_LOOPBACK=1 (unit/E2E tests)."""
import ipaddress, logging, os, random, time
from urllib.parse import urlsplit
import httpx

log = logging.getLogger("mmit.servicenow")
RETRY_STATUS = (429, 500, 502, 503, 504)
MAX_RETRY_AFTER = 30.0
UA = "MMIT-ServiceNow/1 (beta)"
SN_HOST_SUFFIXES = (".service-now.com", ".servicenow.com")


class SNError(Exception):
    """A failed ServiceNow call. status: HTTP status (0 = network / timeout). message: safe to show and log."""
    def __init__(self, status, message, detail=""):
        self.status, self.message, self.detail = int(status or 0), str(message or ""), str(detail or "")
        super().__init__(f"HTTP {self.status}: {self.message}" if self.status else self.message)

    def short(self):
        d = f" ({self.detail[:200]})" if self.detail and self.detail != self.message else ""
        return (f"HTTP {self.status}: " if self.status else "") + self.message[:300] + d


def _loopback(host):
    if host in ("localhost",): return True
    try: return ipaddress.ip_address(host).is_loopback
    except ValueError: return False


def normalize_instance(url, allow_any_host=True):
    """'dev123.service-now.com' / 'https://dev123.service-now.com/now/nav' -> 'https://dev123.service-now.com'.
    Raises ValueError with a plain reason. allow_any_host=False limits the host to ServiceNow-hosted names (tenant admins)."""
    u = (url or "").strip().rstrip("/")
    if not u: raise ValueError("Instance URL is required")
    if "://" not in u: u = "https://" + u
    p = urlsplit(u)
    host = (p.hostname or "").lower()
    if not host: raise ValueError("Instance URL has no host name")
    if p.username or p.password: raise ValueError("Do not put a user name or password in the URL")
    if p.scheme == "http":
        if not (_loopback(host) and os.environ.get("MMIT_SN_ALLOW_LOOPBACK") == "1"):
            raise ValueError("Instance URL must use https://")
    elif p.scheme != "https":
        raise ValueError("Instance URL must use https://")
    elif not allow_any_host and not host.endswith(SN_HOST_SUFFIXES):
        raise ValueError("Use your ServiceNow-hosted instance name (for example https://<instance>.service-now.com). A global administrator can set a custom host.")
    port = f":{p.port}" if p.port else ""
    return f"{p.scheme}://{host}{port}"


class Client:
    def __init__(self, instance_url, auth="basic", username="", password="", client_id="", client_secret="",
                 timeout=(5.0, 20.0), retries=3, backoff=0.5, transport=None, sleep=time.sleep, allow_any_host=True):
        self.base = normalize_instance(instance_url, allow_any_host=allow_any_host)
        self.auth_type = "oauth" if auth == "oauth" else "basic"
        self.username, self._password = username or "", password or ""
        self.client_id, self._client_secret = client_id or "", client_secret or ""
        self.retries, self.backoff, self._sleep = max(0, int(retries)), float(backoff), sleep
        self._token, self._token_exp = None, 0.0
        self.calls = 0
        to = httpx.Timeout(timeout[1], connect=timeout[0]) if isinstance(timeout, (tuple, list)) else httpx.Timeout(timeout)
        kw = {"timeout": to, "follow_redirects": False, "headers": {"Accept": "application/json", "User-Agent": UA}}
        if transport is not None: kw["transport"] = transport
        self._http = httpx.Client(**kw)
        if self.auth_type == "basic" and not (self.username and self._password):
            raise ValueError("Basic authentication needs a user name and password")
        if self.auth_type == "oauth" and not (self.client_id and self._client_secret):
            raise ValueError("OAuth needs a client ID and client secret")

    def close(self):
        try: self._http.close()
        except Exception: pass

    def __enter__(self): return self
    def __exit__(self, *a): self.close()

    # ------------------------------------------------------------ helpers
    def scrub(self, text):
        t = str(text or "")
        for s in (self._password, self._client_secret, self._token):
            if s and len(s) >= 4: t = t.replace(s, "[redacted]")
        return t

    def _err(self, r):
        msg, detail = r.reason_phrase or "error", ""
        try:
            e = (r.json() or {}).get("error") or {}
            msg, detail = e.get("message") or msg, e.get("detail") or ""
        except Exception:
            pass
        if r.status_code == 401: msg = f"Authentication failed ({msg})"
        elif r.status_code == 403: msg = f"Not allowed ({msg})"
        elif r.status_code == 404: msg = f"Not found ({msg})"
        elif r.status_code == 429: msg = f"Rate limited by ServiceNow ({msg})"
        elif 300 <= r.status_code < 400: msg = "Redirected (check the instance URL; the instance may be asleep or behind a login page)"
        return SNError(r.status_code, self.scrub(msg)[:300], self.scrub(detail)[:500])

    def _oauth_token(self, force=False):
        if self._token and not force and time.time() < self._token_exp - 60: return self._token
        try:
            r = self._http.post(self.base + "/oauth_token.do", data={"grant_type": "client_credentials", "client_id": self.client_id,
                                                                     "client_secret": self._client_secret})
        except httpx.HTTPError as e:
            raise SNError(0, f"OAuth token request failed: {type(e).__name__}")
        if r.status_code != 200:
            raise SNError(r.status_code, "OAuth token request was refused (check the client ID / secret and that the client credentials grant is enabled)")
        try:
            j = r.json(); self._token = j["access_token"]; self._token_exp = time.time() + float(j.get("expires_in") or 1800)
        except Exception:
            raise SNError(r.status_code, "OAuth token response was not understood")
        return self._token

    def _auth_kw(self, force_token=False):
        if self.auth_type == "basic": return {"auth": (self.username, self._password)}
        return {"headers": {"Authorization": "Bearer " + self._oauth_token(force_token)}}

    def _retry_wait(self, attempt, r=None):
        if r is not None and r.status_code == 429:
            ra = r.headers.get("Retry-After")
            try:
                if ra is not None: return min(MAX_RETRY_AFTER, max(0.0, float(ra)))
            except ValueError:
                pass
        return min(MAX_RETRY_AFTER, self.backoff * (2 ** attempt)) * (1 + random.random() * 0.1)

    def request(self, method, path, params=None, json=None):
        """-> (status, parsed JSON or None, headers). Raises SNError."""
        url = self.base + path
        refreshed = False
        attempt = 0
        while True:
            self.calls += 1
            try:
                kw = self._auth_kw()
                hdr = dict(kw.pop("headers", {}))
                if json is not None: hdr["Content-Type"] = "application/json"
                r = self._http.request(method, url, params=params, json=json, headers=hdr, **kw)
            except (httpx.TimeoutException, httpx.TransportError) as e:
                if attempt < self.retries:
                    self._sleep(self._retry_wait(attempt)); attempt += 1; continue
                log.warning("servicenow %s %s failed: %s", method, path.split("?")[0], type(e).__name__)
                raise SNError(0, f"Could not reach ServiceNow ({'timed out' if isinstance(e, httpx.TimeoutException) else type(e).__name__})")
            log.info("servicenow %s %s -> %s", method, path.split("?")[0], r.status_code)
            if r.status_code in RETRY_STATUS and attempt < self.retries:
                self._sleep(self._retry_wait(attempt, r)); attempt += 1; continue
            if r.status_code == 401 and self.auth_type == "oauth" and not refreshed:
                refreshed = True; self._oauth_token(force=True); continue
            if r.status_code >= 300: raise self._err(r)
            if r.status_code == 204 or not r.content: return r.status_code, None, r.headers
            try: return r.status_code, r.json(), r.headers
            except ValueError:
                raise SNError(r.status_code, "ServiceNow answered with something other than JSON (the instance may be asleep: wake it from the developer portal)")

    # ------------------------------------------------------------ Table API
    @staticmethod
    def _t(table):
        if not table or not all(c.isalnum() or c == "_" for c in table): raise ValueError("bad table name")
        return "/api/now/table/" + table

    def list(self, table, query="", fields=None, limit=100, max_records=5000, display_value=False):
        out, offset, total = [], 0, None
        limit = max(1, min(int(limit), 1000))
        while len(out) < max_records:
            p = {"sysparm_limit": str(min(limit, max_records - len(out))), "sysparm_offset": str(offset), "sysparm_exclude_reference_link": "true"}
            if query: p["sysparm_query"] = query
            if fields: p["sysparm_fields"] = ",".join(fields) if not isinstance(fields, str) else fields
            if display_value: p["sysparm_display_value"] = "true"
            _, j, h = self.request("GET", self._t(table), params=p)
            rows = (j or {}).get("result") or []
            out.extend(rows)
            try: total = int(h.get("X-Total-Count")) if h.get("X-Total-Count") is not None else total
            except ValueError: pass
            offset += len(rows)
            if len(rows) < int(p["sysparm_limit"]) or (total is not None and offset >= total): break
        return out

    def get(self, table, sys_id, fields=None):
        p = {"sysparm_exclude_reference_link": "true"}
        if fields: p["sysparm_fields"] = ",".join(fields) if not isinstance(fields, str) else fields
        _, j, _ = self.request("GET", f"{self._t(table)}/{sys_id}", params=p)
        return (j or {}).get("result") or {}

    def create(self, table, data):
        _, j, _ = self.request("POST", self._t(table), params={"sysparm_exclude_reference_link": "true"}, json=data)
        return (j or {}).get("result") or {}

    def update(self, table, sys_id, data):
        _, j, _ = self.request("PATCH", f"{self._t(table)}/{sys_id}", params={"sysparm_exclude_reference_link": "true"}, json=data)
        return (j or {}).get("result") or {}

    def delete(self, table, sys_id):
        self.request("DELETE", f"{self._t(table)}/{sys_id}")
        return True

    def ping(self):
        """Test connection: one read of the incident table (proves the URL, the credentials and table read access)."""
        rows = self.list("incident", fields="sys_id,number", limit=1, max_records=1)
        return {"ok": True, "incident_read": True, "sample": (rows[0].get("number") if rows else None)}

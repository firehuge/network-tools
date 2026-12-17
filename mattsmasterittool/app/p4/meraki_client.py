"""Read-only Cisco Meraki Dashboard API v1 client (plain HTTPS through httpx, MMIT's existing HTTP library; no Meraki SDK).

Only GET is implemented, so nothing MMIT does through this client can change a Meraki organization. Authorization is a bearer
API key. Pagination follows the RFC 5988 Link header (rel=next) on the same host only. HTTP 429 waits for Retry-After (capped)
and retries; 5xx and network errors back off and retry; redirects are followed by hand only to an https host in the same
Meraki API family, so the key is never sent anywhere else. The key never appears in an exception, a log line or a repr."""
import re, time, logging, httpx
from urllib.parse import urlsplit

log = logging.getLogger("mmit.meraki")

# Regional Dashboard API base URLs (label, url), alphabetical by label. Custom hosts are not accepted (no SSRF through a base URL).
REGIONS = (
    ("Canada (api.meraki.ca)", "https://api.meraki.ca/api/v1"),
    ("China (api.meraki.cn)", "https://api.meraki.cn/api/v1"),
    ("Global / default (api.meraki.com)", "https://api.meraki.com/api/v1"),
    ("India (api.meraki.in)", "https://api.meraki.in/api/v1"),
    ("US federal (api.gov-meraki.com)", "https://api.gov-meraki.com/api/v1"),
)
DEFAULT_BASE = "https://api.meraki.com/api/v1"
_HOST_FAMILY = re.compile(r"(^|\.)(meraki\.com|meraki\.cn|meraki\.ca|meraki\.in|gov-meraki\.com)$")
_LOOP = re.compile(r"^http://127\.0\.0\.1:\d{2,5}/api/v1$")
KEY_RE = re.compile(r"^[0-9A-Za-z]{20,80}$")
MAX_PAGES = 100


class MerakiError(RuntimeError):
    def __init__(self, status, message):
        super().__init__(message); self.status = int(status or 0); self.message = message


def normalize_base(url, allow_loopback=False):
    """-> a vetted base URL. Only the regional Meraki hosts (or, for tests, an http://127.0.0.1 mock when allowed)."""
    u = (url or "").strip().rstrip("/") or DEFAULT_BASE
    if u in {b for _l, b in REGIONS}: return u
    if allow_loopback and _LOOP.match(u): return u
    raise ValueError("Base URL must be one of the Meraki regional API hosts")


def _same_family(a, b):
    ha, hb = urlsplit(a).hostname or "", urlsplit(b).hostname or ""
    if ha == hb: return True
    return bool(_HOST_FAMILY.search(ha) and _HOST_FAMILY.search(hb)) and urlsplit(b).scheme == "https"


def next_link(header):
    for part in (header or "").split(","):
        m = re.match(r'\s*<([^>]+)>\s*;\s*rel="?next"?', part.strip())
        if m: return m.group(1)
    return None


class Client:
    def __init__(self, base_url, api_key, timeout=20, retries=4, max_wait=60, sleep=time.sleep, transport=None, backoff=1.0):
        self.base = base_url.rstrip("/"); self._key = api_key or ""
        self.retries, self.max_wait, self.sleep, self.backoff = retries, max_wait, sleep, backoff
        self.calls = 0; self.throttled = 0
        kw = {"transport": transport} if transport else {}
        self._c = httpx.Client(timeout=timeout, follow_redirects=False, headers={"Accept": "application/json", "User-Agent": "MMIT-Meraki-ReadOnly/1"}, **kw)

    def __repr__(self): return f"<meraki Client {self.base}>"
    def close(self):
        try: self._c.close()
        except Exception: pass
    def __enter__(self): return self
    def __exit__(self, *a): self.close()

    def _req(self, url, params=None):
        if not (url.startswith(self.base) or _same_family(self.base, url)): raise MerakiError(0, "refused to follow a link to another host")
        attempt = 0
        while True:
            hops, cur, p = 0, url, params
            try:
                while True:
                    self.calls += 1
                    r = self._c.get(cur, params=p, headers={"Authorization": f"Bearer {self._key}"})
                    if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("location") and hops < 3:
                        nxt = str(httpx.URL(cur).join(r.headers["location"]))
                        if not _same_family(self.base, nxt): raise MerakiError(r.status_code, "Meraki redirected to a host outside the Meraki API; not followed")
                        cur, p, hops = nxt, None, hops + 1; continue
                    break
            except httpx.TimeoutException:
                r = None; err = MerakiError(0, "Meraki API timed out")
            except httpx.HTTPError as e:
                r = None; err = MerakiError(0, f"Meraki API unreachable ({type(e).__name__})")
            if r is not None and r.status_code == 429:
                self.throttled += 1
                try: wait = float(r.headers.get("retry-after") or 1)
                except ValueError: wait = 1.0
                if attempt >= self.retries: raise MerakiError(429, "Meraki API rate limit (HTTP 429) persisted after retries")
                self.sleep(min(max(wait, 0.0), self.max_wait)); attempt += 1; continue
            if r is not None and r.status_code >= 500 or r is None:
                if attempt >= self.retries:
                    if r is None: raise err
                    raise MerakiError(r.status_code, f"Meraki API error HTTP {r.status_code}")
                self.sleep(min(self.backoff * (2 ** attempt), self.max_wait)); attempt += 1; continue
            if r.status_code == 401: raise MerakiError(401, "Meraki refused the API key (HTTP 401): check the key and that API access is enabled for the organization")
            if r.status_code == 403: raise MerakiError(403, "Meraki denied access (HTTP 403): the key's admin has no access to this resource")
            if r.status_code == 404: raise MerakiError(404, "Not found (HTTP 404)")
            if r.status_code >= 400:
                try: detail = "; ".join(str(x) for x in (r.json().get("errors") or []))[:200]
                except Exception: detail = ""
                raise MerakiError(r.status_code, f"Meraki API HTTP {r.status_code}" + (f": {detail}" if detail else ""))
            return r

    def get(self, path, **params):
        r = self._req(self.base + path, {k: v for k, v in params.items() if v is not None} or None)
        try: return r.json()
        except ValueError: raise MerakiError(r.status_code, "Meraki API returned non-JSON")

    def get_all(self, path, per_page=1000, max_items=20000, **params):
        """Every page of a list endpoint (Link rel=next), bounded by MAX_PAGES / max_items."""
        params = {k: v for k, v in params.items() if v is not None}
        if per_page: params["perPage"] = per_page
        r = self._req(self.base + path, params); out = []
        for _ in range(MAX_PAGES):
            data = r.json()
            if isinstance(data, dict) and isinstance(data.get("items"), list): data = data["items"]
            if not isinstance(data, list): raise MerakiError(r.status_code, "Meraki API returned an unexpected shape")
            out.extend(data)
            nxt = next_link(r.headers.get("link"))
            if not nxt or len(out) >= max_items: break
            if not _same_family(self.base, nxt) and not nxt.startswith(self.base): break
            r = self._req(nxt)
        return out[:max_items]

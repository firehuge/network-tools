#!/usr/bin/env python3
"""A small, dependency-free client for the MMIT integrator API (standard library only).

What it shows, and what a workflow engine or script should copy:
  * a personal access token (or a client-credentials token) as a Bearer header;
  * paging through a list with the B-13 filter grammar (iter_list);
  * 429 handling: wait for Retry-After and try again;
  * conditional requests: send If-None-Match, reuse the cached body on 304;
  * idempotent creates: one Idempotency-Key per logical create, so a retry after a timeout can never make a second record;
  * errors as exceptions that carry error.code and the request id to quote when asking for help.

Usage:  MMIT_URL=https://mmit.example.org MMIT_TOKEN=mmit_pat_...  python3 mmit_client.py
"""
from __future__ import annotations
import base64, json, os, ssl, sys, time, uuid
import urllib.error, urllib.parse, urllib.request

class MmitError(Exception):
    def __init__(self, status, code, message, request_id=None):
        super().__init__(f"{status} {code}: {message}" + (f" (request {request_id})" if request_id else ""))
        self.status, self.code, self.message, self.request_id = status, code, message, request_id

class MmitClient:
    def __init__(self, base_url, token=None, *, cafile=None, timeout=30, max_retries=5):
        self.base = base_url.rstrip("/"); self.token = token; self.timeout = timeout; self.max_retries = max_retries
        self.ctx = ssl.create_default_context(cafile=cafile) if self.base.startswith("https") else None
        self._etags = {}                       # url -> (etag, parsed body)
        self.last = {}                         # headers of the last answer (rate-limit counters, request id)

    # ---- tokens ----
    def login(self, client_id, client_secret):
        """Exchange client credentials for a 1-hour token. For scripts prefer a personal access token."""
        req = urllib.request.Request(self.base + "/oauth/token", data=urllib.parse.urlencode({"grant_type": "client_credentials"}).encode(),
                                     headers={"Authorization": "Basic " + base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()})
        self.token = self._send(req)[1]["access_token"]; return self.token

    def token_info(self): return self.get("/api/v1/token")

    # ---- plumbing ----
    def _send(self, req):
        try:
            with urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx) as r:
                self.last = {k.lower(): v for k, v in r.headers.items()}; raw = r.read()
                return r.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            self.last = {k.lower(): v for k, v in e.headers.items()}; raw = e.read()
            if e.code == 304: return 304, None
            try: d = json.loads(raw)
            except ValueError: d = {}
            err = d.get("error") if isinstance(d.get("error"), dict) else {}
            raise MmitError(e.code, err.get("code") or (d.get("error") if isinstance(d.get("error"), str) else "error"), err.get("message") or d.get("detail") or e.reason, err.get("request_id"))

    def request(self, method, path, params=None, body=None, idempotency_key=None):
        url = self.base + path + (("?" + urllib.parse.urlencode(params, doseq=True)) if params else "")
        for attempt in range(self.max_retries + 1):
            h = {"Accept": "application/json"}
            if self.token: h["Authorization"] = "Bearer " + self.token
            if body is not None: h["Content-Type"] = "application/json"
            if idempotency_key: h["Idempotency-Key"] = idempotency_key
            cached = self._etags.get(url) if method == "GET" else None
            if cached: h["If-None-Match"] = cached[0]
            req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None, headers=h, method=method)
            try:
                status, data = self._send(req)
            except MmitError as e:
                if e.status == 429 and attempt < self.max_retries:       # rate limited: the server says how long to wait
                    time.sleep(min(60, int(self.last.get("retry-after", "1")))); continue
                if e.status in (502, 503, 504) and attempt < self.max_retries: time.sleep(2 ** attempt); continue
                raise
            if status == 304 and cached: return cached[1]
            if method == "GET" and self.last.get("etag"): self._etags[url] = (self.last["etag"], data)
            return data
        raise MmitError(429, "rate_limited", "still rate limited after retries")

    def get(self, path, **params): return self.request("GET", path, params or None)

    # ---- lists ----
    def iter_list(self, path, page_size=1000, **filters):   # the server allows at most 1000 rows per page
        """Yield every row of a list. Filters use the web-list grammar, e.g. f_status="!=Closed", f_priority="=P1|P2", sort="-created", q="router"."""
        params = dict(filters, limit=page_size); sorted_ = "sort" in filters
        while True:
            d = self.get(path, **params)
            yield from d["items"]
            if sorted_:
                if not d.get("next_page"): return
                params["page"] = d["next_page"]
            else:
                if not d.get("next_after_id"): return
                params["after_id"] = d["next_after_id"]

    # ---- creates (always idempotent) ----
    def create_ticket(self, title, *, key=None, **fields):
        """Pass key=<stable id of this unit of work> (for example your workflow run id + step) so retries replay instead of duplicating."""
        return self.request("POST", "/api/v1/tickets", body=dict(fields, title=title), idempotency_key=key or str(uuid.uuid4()))

    def create_asset(self, name, *, key=None, **fields):
        return self.request("POST", "/api/v1/assets", body=dict(fields, name=name), idempotency_key=key or str(uuid.uuid4()))

if __name__ == "__main__":
    c = MmitClient(os.environ.get("MMIT_URL", "https://mmit.example.org"), os.environ.get("MMIT_TOKEN"))
    info = c.token_info(); print("token:", info["kind"], info["scopes"], "expires in", info["expires_in"] // 3600, "h")
    n = sum(1 for _ in c.iter_list("/api/v1/tickets", f_status="!=Closed", f_priority="=P1|P2"))
    print("open P1/P2 tickets:", n, "| rate limit left:", c.last.get("x-ratelimit-remaining"))
    if "--create" in sys.argv:
        t = c.create_ticket("Router 192.0.2.10 down", priority="P2", key="demo-run-0001-step-1"); print("created", t["key"])

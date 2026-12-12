"""Auto-loaded via run_all PYTHONPATH so every e2e httpx client sends CSRF without per-file imports."""
def _patch():
    try:
        import httpx
    except ImportError:
        return
    if getattr(httpx.Client, "_mmit_csrf_patched", False):
        return
    _orig = httpx.Client.request

    def _login_url(client, url):
        try:
            u = httpx.URL(str(url))
            if not u.host:
                u = httpx.URL(str(client.base_url or "")).join(url)
            if u.host:
                port = f":{u.port}" if u.port else ""
                return f"{u.scheme}://{u.host}{port}/login"
        except Exception:
            pass
        if client.base_url:
            return "/login"
        return None

    def request(self, method, url, *args, **kwargs):
        m = (method or "GET").upper()
        if m not in ("GET", "HEAD", "OPTIONS", "TRACE"):
            tok = self.cookies.get("csrf_token")
            if not tok:
                login = _login_url(self, url)
                if login:
                    try:
                        _orig(self, "GET", login)
                    except Exception:
                        pass
                tok = self.cookies.get("csrf_token")
            if tok:
                headers = kwargs.get("headers")
                if headers is None:
                    headers = {"X-CSRF-Token": tok}
                elif isinstance(headers, dict):
                    headers = dict(headers)
                    headers.setdefault("X-CSRF-Token", tok)
                else:
                    h = httpx.Headers(headers)
                    if "x-csrf-token" not in h:
                        h["X-CSRF-Token"] = tok
                    headers = h
                kwargs["headers"] = headers
                data = kwargs.get("data")
                if isinstance(data, dict) and "csrf_token" not in data:
                    data = dict(data)
                    data["csrf_token"] = tok
                    kwargs["data"] = data
        return _orig(self, method, url, *args, **kwargs)

    httpx.Client.request = request
    httpx.Client._mmit_csrf_patched = True

_patch()

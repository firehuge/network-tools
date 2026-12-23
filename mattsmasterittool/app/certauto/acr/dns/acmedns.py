"""acme-dns (joohoi/acme-dns) provider: CNAME delegation of _acme-challenge to a small DNS server ACR can update.

UNTESTED: built from the acme-dns README. Works with any DNS host: you add one CNAME
(_acme-challenge.<your name> -> <subdomain>.<acme-dns domain>) once, by hand; the real zone is never touched again.
"""
import httpx


class AcmeDNS:
    def __init__(self, settings, secret):
        self.url = (settings.get("url") or "").rstrip("/")
        self.sub = settings.get("subdomain") or ""
        self.user = settings.get("username") or ""
        self.pw = (secret or {}).get("password") or ""
        if not (self.url and self.sub and self.user and self.pw):
            raise ValueError("acme-dns needs the server URL, subdomain, username and password from /register")
        self.fulldomain = settings.get("fulldomain") or ""

    def set_txt(self, records, log=print):
        for _, val in records[-2:]:  # acme-dns keeps the two newest values (name + wildcard)
            httpx.post(f"{self.url}/update", json={"subdomain": self.sub, "txt": val}, timeout=15,
                       headers={"X-Api-User": self.user, "X-Api-Key": self.pw}).raise_for_status()
        log(f"acme-dns: updated {min(2, len(records))} TXT value(s)")

    def clear_txt(self, records, log=print):
        log("acme-dns: values age out on their own; nothing to remove")

    def check(self):
        r = httpx.get(f"{self.url}/health", timeout=10)
        return {"ok": r.status_code == 200, "url": self.url}

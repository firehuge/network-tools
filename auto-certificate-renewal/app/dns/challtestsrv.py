"""Pebble's challenge test server (pebble-challtestsrv) as a DNS provider, for tests and the lab only."""
import httpx


class ChallTestSrv:
    def __init__(self, settings):
        self.url = settings.get("url", "http://127.0.0.1:8055").rstrip("/")

    def set_txt(self, records, log=print):
        for name, val in records:
            httpx.post(f"{self.url}/set-txt", json={"host": name.rstrip(".") + ".", "value": val}, timeout=10).raise_for_status()
        log(f"challtestsrv: set {len(records)} TXT value(s)")

    def clear_txt(self, records, log=print):
        for name, _ in {(n, None) for n, _ in records}:
            httpx.post(f"{self.url}/clear-txt", json={"host": name.rstrip(".") + "."}, timeout=10)

    def check(self):
        return {"ok": True, "url": self.url}

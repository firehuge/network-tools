"""Local Cisco Meraki Dashboard API v1 mock for unit / E2E tests (synthetic data only, no real keys, serials or org IDs).

Bearer key auth, Link-header pagination (rel=next), optional HTTP 429 with Retry-After, per-request log (method, path, status).
Anything other than GET is refused with 405 and logged, so tests can prove MMIT never writes to Meraki."""
import json, threading, copy
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlsplit, parse_qs, urlencode

ORGS = [{"id": "100001", "name": "Example Retail", "licensing": {"model": "co-term"}, "api": {"enabled": True}},
        {"id": "100002", "name": "Example Clinic", "licensing": {"model": "per-device"}, "api": {"enabled": True}}]
NETWORKS = {
    "100001": [{"id": "N_1001", "organizationId": "100001", "name": "Branch Alpha", "productTypes": ["appliance", "switch", "wireless"], "timeZone": "America/Chicago", "tags": ["retail"]},
               {"id": "N_1002", "organizationId": "100001", "name": "Branch Beta", "productTypes": ["wireless"], "timeZone": "America/Chicago", "tags": []}],
    "100002": [{"id": "N_2001", "organizationId": "100002", "name": "Clinic Main", "productTypes": ["wireless"], "timeZone": "America/New_York", "tags": []}],
}
DEVICES = {
    "100001": [
        {"serial": "Q2AA-AAAA-0001", "name": "alpha-ap-1", "model": "MR46", "productType": "wireless", "networkId": "N_1001", "mac": "00:18:0a:00:00:01", "lanIp": "10.10.1.11", "firmware": "wireless-30-6"},
        {"serial": "Q2AA-AAAA-0002", "name": "alpha-sw-1", "model": "MS120-8LP", "productType": "switch", "networkId": "N_1001", "mac": "00:18:0a:00:00:02", "lanIp": "10.10.1.2", "firmware": "switch-16-9"},
        {"serial": "Q2AA-AAAA-0003", "name": "alpha-mx", "model": "MX68", "productType": "appliance", "networkId": "N_1001", "mac": "00:18:0a:00:00:03", "lanIp": None, "firmware": "wired-18-211"},
        {"serial": "Q2AA-AAAA-0004", "name": "beta-ap-1", "model": "MR36", "productType": "wireless", "networkId": "N_1002", "mac": "00:18:0a:00:00:04", "lanIp": "10.10.2.11", "firmware": "wireless-29-7"},
        {"serial": "Q2AA-AAAA-0005", "name": "beta-ap-2", "model": "MR33", "productType": "wireless", "networkId": "N_1002", "mac": "00:18:0a:00:00:05", "lanIp": "10.10.2.12", "firmware": "wireless-26-8"},
    ],
    "100002": [{"serial": "Q2BB-BBBB-0001", "name": "clinic-ap-1", "model": "MR44", "productType": "wireless", "networkId": "N_2001", "mac": "00:18:0a:00:01:01", "lanIp": "10.20.1.11", "firmware": "wireless-30-6"}],
}
STATUS = {"Q2AA-AAAA-0001": "online", "Q2AA-AAAA-0002": "online", "Q2AA-AAAA-0003": "online", "Q2AA-AAAA-0004": "alerting", "Q2AA-AAAA-0005": "dormant",
          "Q2BB-BBBB-0001": "online"}
EOX = {"100001": {"endOfSale": ["Q2AA-AAAA-0005"], "endOfSupport": [], "nearEndOfSupport": ["Q2AA-AAAA-0004"]}, "100002": {}}
LICENSE = {"100001": {"status": "OK", "expirationDate": "Mar 13, 2027 UTC", "licensedDeviceCounts": {"MR": 4, "MS": 1, "MX": 1}}}
SSIDS = [{"number": 0, "name": "Corp", "enabled": True, "authMode": "8021x-radius", "encryptionMode": "wpa-eap", "visible": True, "radiusServers": [{"host": "10.0.0.5", "secret": "MOCK-RADIUS-SECRET"}]},
         {"number": 1, "name": "Guest", "enabled": True, "authMode": "psk", "encryptionMode": "wpa", "psk": "MOCK-PSK-DO-NOT-STORE", "visible": True},
         {"number": 2, "name": "Unconfigured SSID 3", "enabled": False, "authMode": "open", "visible": True}]
CONN_STATS = {"N_1001": {"assoc": 2, "auth": 3, "dhcp": 1, "dns": 0, "success": 94}, "N_1002": {"assoc": 0, "auth": 0, "dhcp": 0, "dns": 0, "success": 0},
              "N_2001": {"assoc": 0, "auth": 1, "dhcp": 0, "dns": 0, "success": 49}}
FIRMWARE = {"N_1001": {"products": {
    "wireless": {"currentVersion": {"shortName": "MR 30.6", "firmware": "wireless-30-6"}, "nextUpgrade": {"time": "", "toVersion": {}},
                 "availableVersions": [{"shortName": "MR 30.7", "releaseType": "stable", "releaseDate": "2026-10-01T00:00:00Z"}, {"shortName": "MR 31.1", "releaseType": "beta", "releaseDate": "2026-11-01T00:00:00Z"}]},
    "switch": {"currentVersion": {"shortName": "MS 16.9"}, "nextUpgrade": {"time": "2027-01-10T08:00:00Z", "toVersion": {"shortName": "MS 17.1"}}, "availableVersions": []},
    "appliance": {"currentVersion": {"shortName": "MX 18.211"}, "nextUpgrade": {}, "availableVersions": [{"shortName": "MX 18.211", "releaseType": "stable", "releaseDate": "2026-06-01T00:00:00Z"}]}}},
    "N_1002": {"products": {"wireless": {"currentVersion": {"shortName": "MR 29.7"}, "availableVersions": [{"shortName": "MR 30.7", "releaseType": "stable", "releaseDate": "2026-10-01T00:00:00Z"}]}}}}


class MerakiMock:
    def __init__(self, key="MockKey0123456789abcdef0123456789abcdef", page_size=2):
        self.key, self.page_size = key, page_size
        self.status = dict(STATUS); self.log = []; self.throttle = 0; self.fail5xx = 0; self.lock = threading.Lock()
        self.srv = None

    def start(self):
        mock = self
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def _send(self, code, body=None, headers=None):
                data = json.dumps(body).encode() if body is not None else b""
                # log before answering: the client can return (and a test assert on mock.log) as soon as the body is written
                with mock.lock: mock.log.append((self.command, urlsplit(self.path).path, code))
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                for k, v in (headers or {}).items(): self.send_header(k, v)
                self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
            def _deny(self): self._send(405, {"errors": ["read-only mock"]})
            do_POST = do_PUT = do_DELETE = do_PATCH = _deny
            def do_GET(self):
                u = urlsplit(self.path); p = u.path; qs = parse_qs(u.query)
                if self.headers.get("Authorization") != f"Bearer {mock.key}": return self._send(401, {"errors": ["Invalid API key"]})
                if mock.throttle > 0:
                    mock.throttle -= 1; return self._send(429, {"errors": ["API rate limit exceeded for organization"]}, {"Retry-After": "1"})
                if mock.fail5xx > 0:
                    mock.fail5xx -= 1; return self._send(502, {"errors": ["bad gateway"]})
                pre = "/api/v1"
                if not p.startswith(pre): return self._send(404, {"errors": ["Not found"]})
                p = p[len(pre):]; parts = p.strip("/").split("/")
                if p == "/organizations": return self._send(200, ORGS)
                if len(parts) >= 3 and parts[0] == "organizations":
                    oid = parts[1]
                    if oid not in NETWORKS: return self._send(404, {"errors": ["Not found"]})
                    rest = "/".join(parts[2:])
                    if rest == "networks": return self._page(copy.deepcopy(NETWORKS[oid]), qs)
                    if rest == "devices": return self._page(copy.deepcopy(DEVICES[oid]), qs)
                    if rest == "devices/statuses":
                        return self._page([{"serial": d["serial"], "name": d["name"], "status": mock.status.get(d["serial"], "online"), "networkId": d["networkId"],
                                            "productType": d["productType"], "lastReportedAt": "2026-12-15T07:00:00Z"} for d in DEVICES[oid]], qs)
                    if rest == "licenses/overview":
                        return self._send(200, LICENSE[oid]) if oid in LICENSE else self._send(400, {"errors": ["Organization does not support co-termination licensing"]})
                    if rest == "inventory/devices":
                        st = (qs.get("eoxStatuses[]") or [""])[0]
                        return self._page([{"serial": s, "eoxStatus": st} for s in EOX.get(oid, {}).get(st, [])], qs)
                if len(parts) >= 3 and parts[0] == "networks":
                    nid = parts[1]; rest = "/".join(parts[2:])
                    if rest == "wireless/ssids":
                        return self._send(200, copy.deepcopy(SSIDS)) if nid in CONN_STATS else self._send(400, {"errors": ["Wireless is not enabled"]})
                    if rest == "wireless/connectionStats": return self._send(200, CONN_STATS.get(nid, {}))
                    if rest == "firmwareUpgrades": return self._send(200, FIRMWARE.get(nid, {"products": {}}))
                return self._send(404, {"errors": ["Not found"]})
            def _page(self, items, qs):
                per = min(int((qs.get("perPage") or ["1000"])[0]), mock.page_size)
                start = int((qs.get("startingAfter") or ["0"])[0])
                chunk = items[start:start + per]; hdr = {}
                if start + per < len(items):
                    q2 = {k: v[0] for k, v in qs.items()}; q2["startingAfter"] = str(start + per)
                    hdr["Link"] = f'<http://127.0.0.1:{mock.port}{urlsplit(self.path).path}?{urlencode(q2)}>; rel=next'
                return self._send(200, chunk, hdr)
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H); self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{self.port}/api/v1"

    def stop(self):
        if self.srv: self.srv.shutdown(); self.srv.server_close()

    def methods(self): return {m for m, _p, _s in self.log}

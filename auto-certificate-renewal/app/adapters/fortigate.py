"""Fortinet FortiGate (FortiOS 7.x) over the REST API with an API-user token.

Install: POST /api/v2/monitor/vpn-certificate/local/import  (type=pkcs12, scope=global)
         intermediates: POST /api/v2/monitor/vpn-certificate/ca/import (FortiOS names them CA_Cert_N)
Check:   GET  /api/v2/monitor/system/certificate/download?mkey=<name>&type=local-cer
Bind:    admin-gui      PUT /api/v2/cmdb/system/global          {"admin-server-cert": name}
         sslvpn         PUT /api/v2/cmdb/vpn.ssl/settings        {"servercert": name}
         ssl-ssh-profile PUT /api/v2/cmdb/firewall/ssl-ssh-profile/<p> {"server-cert": [{"name": name}]}
Remove:  DELETE /api/v2/cmdb/vpn.certificate/local/<name>
FortiOS changes are live immediately (no candidate config), so ACR verifies right after each change.
"""
import base64

import httpx

from ..cryptopolicy import client_context
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from ..certs import new_passphrase
from .base import Adapter, AdapterError, Capability


class FortiGate(Adapter):
    cap = Capability(
        kind="fortigate", label="Fortinet FortiGate", status="docs-only",
        bindings=["admin-gui", "sslvpn", "ssl-ssh-profile"],
        creds=["api_key"],
        limitations=[
            "FortiOS has its own ACME client (config system acme / 'Use Let's Encrypt'), but only HTTP-01 on port 80 of an interface and only for the GUI/SSL VPN certificate; no DNS-01, no wildcards, no pushing to other devices. ACR replaces that with central DNS-01.",
            "API users are bound to trusted hosts: add the ACR server's IP to the API user's trusthost list.",
            "Changes apply immediately (no commit). Rebinding admin-gui restarts the HTTPS admin service: the GUI drops for a few seconds.",
            "Intermediate CA imports get automatic names (CA_Cert_N); ACR skips ones already present.",
            "Admin profile needs read-write on 'VPN' (certificates) and, for admin-gui binding, 'System'.",
        ])

    def _c(self):
        if not hasattr(self, "_cl"):
            self._cl = httpx.Client(base_url=f"https://{self.host}:{self.port or 443}", verify=client_context(self.verify_tls), timeout=60,
                                    headers={"Authorization": f"Bearer {self.creds.get('api_key', '')}"})
        return self._cl

    def _req(self, method, path, **kw):
        params = kw.pop("params", {}) or {}
        if self.settings.get("vdom"):
            params.setdefault("vdom", self.settings["vdom"])
        r = self._c().request(method, path, params=params, **kw)
        if r.status_code in (401, 403):
            raise AdapterError(f"FortiGate refused {method} {path} ({r.status_code}): check the API user's profile and trusted hosts")
        return r

    def _json(self, r, what):
        try:
            j = r.json()
        except Exception as e:
            raise AdapterError(f"{what}: HTTP {r.status_code}, not JSON") from e
        if r.status_code >= 400 or j.get("status") not in (None, "success"):
            raise AdapterError(f"{what}: HTTP {r.status_code} {j.get('cli_error') or j.get('error') or j.get('status')}")
        return j

    def preflight(self):
        j = self._json(self._req("GET", "/api/v2/monitor/system/status"), "status")
        res = j.get("results", {})
        out = {"hostname": res.get("hostname", ""), "model": res.get("model_name", "") + " " + res.get("model_number", ""),
               "serial": j.get("serial", ""), "version": j.get("version", "")}
        self.log(f"fortigate: {out['hostname']} {out['version']}")
        return out

    def install(self, bundle):
        pw = new_passphrase()
        body = {"type": "pkcs12", "certname": bundle.name, "password": pw, "scope": self.settings.get("scope", "global"),
                "file_content": base64.b64encode(bundle.pkcs12(pw)).decode()}
        self._json(self._req("POST", "/api/v2/monitor/vpn-certificate/local/import", json=body), "import local certificate")
        self.log(f"fortigate: imported {bundle.name}")
        if self.settings.get("import_chain", True):
            have = self._ca_fingerprints()
            for ca in bundle.chain:
                if ca.fingerprint(hashes.SHA256()).hex() in have:
                    continue
                pem = ca.public_bytes(serialization.Encoding.PEM)
                r = self._req("POST", "/api/v2/monitor/vpn-certificate/ca/import",
                              json={"import_method": "file", "scope": self.settings.get("scope", "global"),
                                    "file_content": base64.b64encode(pem).decode()})
                if r.status_code < 400:
                    self.log("fortigate: imported intermediate CA")
                else:
                    self.log(f"fortigate: intermediate CA import skipped (HTTP {r.status_code})")

    def _ca_fingerprints(self) -> set[str]:
        out = set()
        r = self._req("GET", "/api/v2/cmdb/vpn.certificate/ca")
        if r.status_code >= 400:
            return out
        for e in r.json().get("results", []):
            try:
                out.add(x509.load_pem_x509_certificate(e.get("ca", "").encode()).fingerprint(hashes.SHA256()).hex())
            except Exception:
                pass
        return out

    def _download(self, name) -> bytes | None:
        r = self._req("GET", "/api/v2/monitor/system/certificate/download", params={"mkey": name, "type": "local-cer"})
        if r.status_code != 200 or b"BEGIN CERTIFICATE" not in r.content:
            return None
        return r.content

    def installed_ok(self, bundle):
        pem = self._download(bundle.name)
        if not pem:
            return False
        return x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex() == bundle.sha256

    def bind(self, name, binding):
        t = binding.get("type")
        if t == "admin-gui":
            cur = self._json(self._req("GET", "/api/v2/cmdb/system/global"), "read global")["results"]
            prev = cur.get("admin-server-cert")
            self._json(self._req("PUT", "/api/v2/cmdb/system/global", json={"admin-server-cert": name}), "set admin-server-cert")
        elif t == "sslvpn":
            cur = self._json(self._req("GET", "/api/v2/cmdb/vpn.ssl/settings"), "read sslvpn")["results"]
            prev = cur.get("servercert")
            self._json(self._req("PUT", "/api/v2/cmdb/vpn.ssl/settings", json={"servercert": name}), "set sslvpn servercert")
        elif t == "ssl-ssh-profile":
            p = binding["name"]
            r = self._req("GET", f"/api/v2/cmdb/firewall/ssl-ssh-profile/{p}")
            if r.status_code == 404:
                if not binding.get("create"):
                    raise AdapterError(f"ssl-ssh-profile '{p}' does not exist")
                self._json(self._req("POST", "/api/v2/cmdb/firewall/ssl-ssh-profile",
                                     json={"name": p, "comment": "ACR test profile (not used by any policy)",
                                           "server-cert-mode": "replace", "server-cert": [{"name": name}]}), "create ssl-ssh-profile")
                prev = None
            else:
                res = self._json(r, "read ssl-ssh-profile")["results"]
                res = res[0] if isinstance(res, list) else res
                sc = res.get("server-cert") or []
                prev = sc[0]["name"] if isinstance(sc, list) and sc else (sc if isinstance(sc, str) else None)
                self._json(self._req("PUT", f"/api/v2/cmdb/firewall/ssl-ssh-profile/{p}", json={"server-cert": [{"name": name}]}), "set server-cert")
        else:
            return super().bind(name, binding)
        self.log(f"fortigate: {t} {binding.get('name', '')} -> {name} (was {prev})")
        return prev

    def remove(self, name):
        self.guard_name(name)
        self._json(self._req("DELETE", f"/api/v2/cmdb/vpn.certificate/local/{name}"), f"delete {name}")
        self.log(f"fortigate: deleted {name}")

    def inventory(self):
        from .base import pem_row
        rows = []
        g = self._req("GET", "/api/v2/cmdb/system/global").json().get("results", {})
        used = {g.get("admin-server-cert"): ["admin-gui"]}
        for e in self._json(self._req("GET", "/api/v2/cmdb/vpn.certificate/local"), "list local")["results"]:
            pem = self._download(e["name"])
            row = pem_row(e["name"], pem) if pem else {"name": e["name"], "error": "no certificate body"}
            row.update(has_key=True, ca=False, used_by=used.get(e["name"], []), source=e.get("source", ""), q_ref=e.get("q_ref"))
            rows.append(row)
        if self.settings.get("inventory_cas"):
            for e in self._json(self._req("GET", "/api/v2/cmdb/vpn.certificate/ca"), "list ca")["results"]:
                rows.append(pem_row(e["name"], e.get("ca", ""), has_key=False, ca=True, used_by=[], source=e.get("source", "")))
        return rows

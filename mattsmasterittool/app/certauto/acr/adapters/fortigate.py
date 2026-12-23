"""Fortinet FortiGate (FortiOS 7.x) over the REST API with an API-user token.

Install: POST /api/v2/monitor/vpn-certificate/local/import  (type=pkcs12, scope=global)
         CA chain first, root first: POST /api/v2/monitor/vpn-certificate/ca/import (FortiOS names them CA_Cert_N)
Check:   GET  /api/v2/monitor/system/certificate/download?mkey=<name>&type=local-cer
Bind:    admin-gui      PUT /api/v2/cmdb/system/global          {"admin-server-cert": name}
         sslvpn         PUT /api/v2/cmdb/vpn.ssl/settings        {"servercert": name}
         ssl-ssh-profile PUT /api/v2/cmdb/firewall/ssl-ssh-profile/<p> {"server-cert": [{"name": name}]}
         ipsec-phase1    PUT /api/v2/cmdb/vpn.ipsec/phase1-interface/<p> {"certificate": [{"name": name}]}
Remove:  DELETE /api/v2/cmdb/vpn.certificate/local/<name>
FortiOS changes are live immediately (no candidate config), so ACR verifies right after each change: an API read-back of
the binding, plus a TLS handshake when the binding has verify_port (admin-gui and sslvpn listen; an ssl-ssh-profile does not).
HA (FGCP): preflight refuses a unit that is not the primary; after a change it waits for the cluster checksums to match.
"""
import base64
import time

import httpx

_TRANSPORT = (httpx.TransportError, OSError)

from ..cryptopolicy import client_context
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from ..certs import new_passphrase
from .base import Adapter, AdapterError, Capability


class FortiGate(Adapter):
    cap = Capability(
        kind="fortigate", label="Fortinet FortiGate", status="live-verified",
        bindings=["admin-gui", "ipsec-phase1", "sslvpn", "ssl-ssh-profile", "user-peer"],
        creds=["api_key"],
        limitations=[
            "FortiOS has its own ACME client (config system acme / 'Use Let's Encrypt'), but only HTTP-01 on port 80 of an interface and only for the GUI/SSL VPN certificate; no DNS-01, no wildcards, no pushing to other devices. ACR replaces that with central DNS-01.",
            "API users are bound to trusted hosts: add the ACR server's IP to the API user's trusthost list.",
            "Changes apply immediately (no commit). Rebinding admin-gui restarts the HTTPS admin service: the GUI drops for a few seconds.",
            "CA imports get automatic names (CA_Cert_N); ACR imports the chain root-first before the leaf and skips CAs already present.",
            "Binding 'user-peer' (PKI user / certificate auth): new placement creates an acr-* user peer trusting the issuing CA of the deployed certificate's chain (ca_level root for the top CA); rotation changes the CA of an existing peer; rollback restores the previous CA or deletes the ACR-created peer.",
            "Bindings 'admin-gui' and 'sslvpn' are single slots: a new placement and a rotation are the same change (previous certificate restored on rollback).",
            "FIPS-CC mode: FortiOS refuses a leaf whose root/intermediates are not present as CA certificates, and a leaf without Basic Constraints (the default AD CS policy module omits it on end-entity certs; use a policy module such as TameMyCerts to add CA:FALSE — see docs/ADCS.md). ACR checks this before changing anything; a root missing from the issued chain (ACME) can be given with the extra_ca_pem device setting. Non-critical CA:FALSE is accepted.",
            "API user profile (least privilege, docs/REQUIREMENTS.md): VPN read-write (certificates); Firewall custom 'Other' read-write for ssl-ssh-profile bindings; System custom 'Configuration' read-write only for the admin-gui binding; everything else none; trusted host = the ACR server /32.",
            "HA (FGCP): ACR changes only the primary (preflight refuses a secondary) and waits for the cluster configuration checksums to match after a change.",
            "Rebinding admin-gui also restarts the REST API (same HTTPS listener); ACR retries the read-back while it comes back.",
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
        out["ha"] = self._ha_state(out["hostname"])
        out["fips_cc"] = self._fips_cc()
        out["operational_mode"] = "fips-cc" if out["fips_cc"] else "normal"
        if out["fips_cc"]:
            self.log("fortigate: FIPS-CC mode: CA chain is imported before the leaf; the leaf needs Basic Constraints")
        if out["ha"]["mode"] != "standalone" and not out["ha"]["primary"] and not self.settings.get("allow_secondary"):
            raise AdapterError(f"FortiGate {out['hostname']} is not the HA primary: point ACR at the cluster/primary address")
        return out

    def _ha_state(self, hostname=""):
        """FGCP mode, member count and whether the unit we talk to is the primary."""
        st = {"mode": "standalone", "members": 1, "primary": True}
        r = self._req("GET", "/api/v2/cmdb/system/ha")
        if r.status_code >= 400:
            return st
        res = r.json().get("results", {})
        st["mode"] = (res[0] if isinstance(res, list) and res else res).get("mode", "standalone") if res else "standalone"
        if st["mode"] == "standalone":
            return st
        peers = self._req("GET", "/api/v2/monitor/system/ha-peer").json().get("results", []) or []
        st["members"] = len(peers)
        me = [p for p in peers if p.get("hostname") == hostname] or peers[:1]
        st["primary"] = bool(me and (me[0].get("primary") or me[0].get("master")))
        self.log(f"fortigate: HA {st['mode']}, {st['members']} member(s), connected unit is {'primary' if st['primary'] else 'NOT primary'}")
        return st

    def commit(self, note=""):
        """No candidate config on FortiOS. In a cluster, wait (up to ha_sync_wait s) until every member has the same checksum."""
        try:
            ha = self._ha_state()
        except _TRANSPORT:
            return
        if ha["members"] < 2:
            return
        end = time.time() + int(self.settings.get("ha_sync_wait", 60))
        while True:
            try:
                sums = {(m.get("checksum") or {}).get("all") for m in self._req("GET", "/api/v2/monitor/system/ha-checksums").json().get("results", [])}
            except _TRANSPORT:
                sums = {None, "?"}
            if len(sums) == 1 and None not in sums:
                self.log(f"fortigate: HA config in sync on {ha['members']} members")
                return
            if time.time() > end:
                raise AdapterError("FortiGate HA members did not reach the same configuration checksum after the change")
            time.sleep(5)

    def _fips_cc(self) -> bool:
        if not hasattr(self, "_fips"):
            r = self._req("GET", "/api/v2/cmdb/system/fips-cc")
            try:
                self._fips = r.status_code < 400 and (r.json().get("results") or {}).get("status") == "enable"
            except ValueError:
                self._fips = False
        return self._fips

    def _trust_anchors(self, bundle):
        """CA certificates to import before the leaf, root first (FIPS-CC refuses a leaf whose issuers are not present)."""
        cas = list(bundle.chain)
        extra = self.settings.get("extra_ca_pem") or ""
        if extra.strip():
            cas += x509.load_pem_x509_certificates(extra.encode())
        seen, out = set(), []
        for ca in reversed(cas):
            fp = ca.fingerprint(hashes.SHA256()).hex()
            if fp not in seen:
                seen.add(fp)
                out.append(ca)
        return out

    def _issuance_path(self, bundle):
        """Only the CAs that actually issued this certificate (leaf issuer up to a self-signed root), root first.
        A trust-list placement (certificate profile, PKI peer) must not pick up an unrelated extra_ca_pem root."""
        pool = list(bundle.chain)
        extra = self.settings.get("extra_ca_pem") or ""
        if extra.strip():
            pool += x509.load_pem_x509_certificates(extra.encode())
        path, cur, seen = [], bundle.cert, set()
        while cur.issuer != cur.subject:
            cands = [c for c in pool if c.subject == cur.issuer and c.fingerprint(hashes.SHA256()) not in seen and _issued_by(cur, c)]
            if not cands:
                break
            nxt = next((c for c in cands if c.issuer == c.subject), cands[0])   # prefer the self-signed root
            seen.add(nxt.fingerprint(hashes.SHA256()))
            path.append(nxt)
            cur = nxt
        return list(reversed(path))

    def install(self, bundle):
        self._last_bundle = bundle
        fips = self._fips_cc()
        if fips:
            try:
                bundle.cert.extensions.get_extension_for_class(x509.BasicConstraints)
            except x509.ExtensionNotFound:
                raise AdapterError("FortiGate is in FIPS-CC mode, which refuses a certificate without the Basic Constraints "
                                   "extension; have the issuer add Basic Constraints (CA:FALSE) - for AD CS, the default "
                                   "policy module omits it, so use a policy module such as TameMyCerts (docs/ADCS.md)")
        if self.settings.get("import_chain", True) or fips:
            have = self._ca_fingerprints()
            for ca in self._trust_anchors(bundle):
                if ca.fingerprint(hashes.SHA256()).hex() in have:
                    continue
                pem = ca.public_bytes(serialization.Encoding.PEM)
                r = self._req("POST", "/api/v2/monitor/vpn-certificate/ca/import",
                              json={"import_method": "file", "scope": self.settings.get("scope", "global"),
                                    "file_content": base64.b64encode(pem).decode()})
                if r.status_code < 400:
                    self.log(f"fortigate: imported CA {ca.subject.rfc4514_string()}")
                else:
                    self.log(f"fortigate: CA import skipped (HTTP {r.status_code})")
        pw = new_passphrase()
        body = {"type": "pkcs12", "certname": bundle.name, "password": pw, "scope": self.settings.get("scope", "global"),
                "file_content": base64.b64encode(bundle.pkcs12(pw)).decode()}
        r = self._req("POST", "/api/v2/monitor/vpn-certificate/local/import", json=body)
        try:
            self._json(r, "import local certificate")
        except AdapterError as e:
            if fips:
                raise AdapterError(f"{e} (FIPS-CC mode: the issuing root and any intermediates must be importable as CA "
                                   "certificates first; supply a missing root with the extra_ca_pem device setting)") from e
            raise
        self.log(f"fortigate: imported {bundle.name}")

    def _ca_fingerprints(self) -> set[str]:
        return set(self._ca_by_fp())

    def _ca_by_fp(self) -> dict:
        """{sha256 fingerprint: FortiOS CA object name} for every CA certificate on the device."""
        out = {}
        r = self._req("GET", "/api/v2/cmdb/vpn.certificate/ca")
        if r.status_code >= 400:
            return out
        for e in r.json().get("results", []):
            pem = (e.get("ca") or "").encode()
            if not pem and e.get("source") == "user":  # FortiOS 7.4 leaves 'ca' empty in the list; fetch user CAs one by one
                d = self._req("GET", "/api/v2/monitor/system/certificate/download", params={"mkey": e.get("name", ""), "type": "ca"})
                pem = d.content if d.status_code == 200 else b""
            try:
                out[x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex()] = e.get("name")
            except Exception:
                pass
        return out

    def _download(self, name) -> bytes | None:
        r = self._req("GET", "/api/v2/monitor/system/certificate/download", params={"mkey": name, "type": "local-cer"})
        if r.status_code != 200 or b"BEGIN CERTIFICATE" not in r.content:
            return None
        return r.content

    def installed_ok(self, bundle):
        self._last_bundle = bundle
        pem = self._download(bundle.name)
        if not pem:
            return False
        return x509.load_pem_x509_certificate(pem).fingerprint(hashes.SHA256()).hex() == bundle.sha256

    def bind(self, name, binding):
        t = binding.get("type")
        if t == "admin-gui":
            cur = self._json(self._req("GET", "/api/v2/cmdb/system/global"), "read global")["results"]
            prev = cur.get("admin-server-cert")
            try:  # the HTTPS admin service (and this REST API) restarts right after the change
                self._json(self._req("PUT", "/api/v2/cmdb/system/global", json={"admin-server-cert": name}), "set admin-server-cert")
            except _TRANSPORT as e:
                self.log(f"fortigate: admin HTTPS restarted during the change ({type(e).__name__}); read-back decides")
                self._reset()
        elif t == "sslvpn":
            cur = self._json(self._req("GET", "/api/v2/cmdb/vpn.ssl/settings"), "read sslvpn")["results"]
            prev = cur.get("servercert")
            self._json(self._req("PUT", "/api/v2/cmdb/vpn.ssl/settings", json={"servercert": name}), "set sslvpn servercert")
        elif t == "user-peer":
            return self._bind_peer(name, binding)
        elif t == "ipsec-phase1":
            p = binding["name"]
            r = self._req("GET", f"/api/v2/cmdb/vpn.ipsec/phase1-interface/{p}")
            if r.status_code == 404:
                raise AdapterError(f"ipsec phase1-interface '{p}' does not exist")
            res = self._json(r, "read ipsec phase1-interface")["results"]
            res = res[0] if isinstance(res, list) else res
            if res.get("authmethod") != "signature":
                raise AdapterError(f"ipsec phase1-interface '{p}' uses authmethod={res.get('authmethod')}; "
                                   "certificate rotation requires authmethod=signature")
            certs = res.get("certificate") or []
            prev = certs[0]["name"] if isinstance(certs, list) and certs else (certs if isinstance(certs, str) else None)
            self._json(self._req("PUT", f"/api/v2/cmdb/vpn.ipsec/phase1-interface/{p}",
                                 json={"certificate": [{"name": name}]}), "set ipsec phase1 certificate")
        elif t == "ssl-ssh-profile":
            p = binding["name"]
            r = self._req("GET", f"/api/v2/cmdb/firewall/ssl-ssh-profile/{p}")
            if r.status_code == 404:
                if not binding.get("create"):
                    raise AdapterError(f"ssl-ssh-profile '{p}' does not exist")
                self.guard_name(p)  # ACR only creates (and may later delete) profiles named acr-*
                # A plain POST trips FortiOS 7.4 validation (QUIC/port defaults, category exemptions) yet still saves the
                # object, so clone the built-in deep-inspection profile, drop its category exemptions (replace mode
                # refuses them) and switch it to replace mode with our certificate. FortiOS silently keeps re-sign on a
                # profile that does not do deep inspection, so the read-back checks the mode too.
                src = binding.get("clone_from", "deep-inspection")
                try:
                    self._json(self._req("POST", f"/api/v2/cmdb/firewall/ssl-ssh-profile/{src}",
                                         params={"action": "clone", "nkey": p}), f"clone ssl-ssh-profile {src}")
                    self._json(self._req("PUT", f"/api/v2/cmdb/firewall/ssl-ssh-profile/{p}",
                                         json={"comment": "ACR test profile (not used by any policy)", "ssl-exempt": [],
                                               "server-cert-mode": "replace", "server-cert": [{"name": name}]}), "set up ssl-ssh-profile")
                except AdapterError:
                    if self._req("GET", f"/api/v2/cmdb/firewall/ssl-ssh-profile/{p}").status_code == 200:
                        self._req("DELETE", f"/api/v2/cmdb/firewall/ssl-ssh-profile/{p}")  # leave nothing half-made
                    raise
                prev = None
            else:
                res = self._json(r, "read ssl-ssh-profile")["results"]
                res = res[0] if isinstance(res, list) else res
                if res.get("server-cert-mode") != "replace":
                    raise AdapterError(f"ssl-ssh-profile '{p}' is in {res.get('server-cert-mode')} mode; FortiOS only uses "
                                       "server-cert in replace mode (inbound/server protection)")
                sc = res.get("server-cert") or []
                prev = sc[0]["name"] if isinstance(sc, list) and sc else (sc if isinstance(sc, str) else None)
                self._json(self._req("PUT", f"/api/v2/cmdb/firewall/ssl-ssh-profile/{p}", json={"server-cert": [{"name": name}]}), "set server-cert")
        else:
            return super().bind(name, binding)
        self.log(f"fortigate: {t} {binding.get('name', '')} -> {name} (was {prev})")
        return prev

    def _peer_ca_target(self, binding):
        """The CA object a PKI user (user peer) should trust: the issuer of the deployed leaf (ca_level 'issuer',
        default) or the top of its chain ('root'), as named on the device after import."""
        b = getattr(self, "_last_bundle", None)
        if b is None:
            raise AdapterError("user-peer: no certificate installed in this run")
        cas = self._issuance_path(b)   # root first, only CAs that issued this certificate
        if not cas:
            raise AdapterError("user-peer: the certificate has no CA chain (set extra_ca_pem)")
        want = cas[0] if binding.get("ca_level") == "root" else next((c for c in cas if c.subject == b.cert.issuer), cas[-1])
        name = self._ca_by_fp().get(want.fingerprint(hashes.SHA256()).hex())
        if not name:
            raise AdapterError(f"user-peer: CA {want.subject.rfc4514_string()} is not on the device after import")
        return name

    def _bind_peer(self, name, binding):
        """PKI user (config user peer): new placement creates an acr-* peer that trusts the chain's CA; rotation
        changes the CA of an existing peer (for example when the issuing CA is renewed). Returns 'ca:<previous CA>'."""
        p, ca = binding["name"], self._peer_ca_target(binding)
        r = self._req("GET", f"/api/v2/cmdb/user/peer/{p}")
        if r.status_code == 404:
            if not binding.get("create"):
                raise AdapterError(f"user peer '{p}' does not exist")
            self.guard_name(p)
            body = {"name": p, "ca": ca}
            if binding.get("subject"):
                body["subject"] = binding["subject"]
            self._json(self._req("POST", "/api/v2/cmdb/user/peer", json=body), "create user peer")
            prev = None
        else:
            res = self._json(r, "read user peer")["results"]
            res = res[0] if isinstance(res, list) else res
            prev = "ca:" + (res.get("ca") or "")
            self._json(self._req("PUT", f"/api/v2/cmdb/user/peer/{p}", json={"ca": ca}), "set user peer CA")
        self._last_peer_ca = ca
        self.log(f"fortigate: user peer {p} CA -> {ca} (was {prev})")
        return prev

    def _reset(self):
        if hasattr(self, "_cl"):
            try:
                self._cl.close()
            except Exception:
                pass
            del self._cl

    def close(self):
        self._reset()

    def _read_binding(self, binding):
        t = binding.get("type")
        if t == "admin-gui":
            return self._json(self._req("GET", "/api/v2/cmdb/system/global"), "read global")["results"].get("admin-server-cert")
        if t == "sslvpn":
            return self._json(self._req("GET", "/api/v2/cmdb/vpn.ssl/settings"), "read sslvpn")["results"].get("servercert")
        if t == "user-peer":
            r = self._req("GET", f"/api/v2/cmdb/user/peer/{binding['name']}")
            if r.status_code == 404:
                return None
            res = self._json(r, "read user peer")["results"]
            return (res[0] if isinstance(res, list) else res).get("ca")
        if t == "ipsec-phase1":
            r = self._req("GET", f"/api/v2/cmdb/vpn.ipsec/phase1-interface/{binding['name']}")
            if r.status_code == 404:
                return None
            res = self._json(r, "read ipsec phase1-interface")["results"]
            res = res[0] if isinstance(res, list) else res
            if res.get("authmethod") != "signature":
                return None
            certs = res.get("certificate") or []
            return certs[0]["name"] if isinstance(certs, list) and certs else (certs if isinstance(certs, str) else None)
        if t == "ssl-ssh-profile":
            r = self._req("GET", f"/api/v2/cmdb/firewall/ssl-ssh-profile/{binding['name']}")
            if r.status_code == 404:
                return None
            res = self._json(r, "read ssl-ssh-profile")["results"]
            res = res[0] if isinstance(res, list) else res
            if res.get("server-cert-mode") != "replace":
                self.log(f"fortigate: ssl-ssh-profile {binding['name']} is in {res.get('server-cert-mode')} mode, server-cert unused")
                return None
            sc = res.get("server-cert") or []
            return sc[0]["name"] if isinstance(sc, list) and sc else (sc if isinstance(sc, str) else None)
        return None

    def bound_ok(self, bundle, binding):
        """API read-back of the binding (all types), then the TLS handshake when verify_port is set. Transport errors while
        the admin HTTPS service restarts count as 'not yet' so the caller retries."""
        try:
            cur = self._read_binding(binding)
        except _TRANSPORT:
            self._reset()
            return False
        if binding.get("type") == "user-peer":
            ok = cur == getattr(self, "_last_peer_ca", object())
            self.log(f"fortigate: user peer {binding['name']} read-back CA {cur}: {'ok' if ok else 'MISMATCH'}")
            return ok
        if binding.get("type") in ("admin-gui", "ipsec-phase1", "sslvpn", "ssl-ssh-profile") and cur != bundle.name:
            self.log(f"fortigate: read-back shows {binding.get('type')} -> {cur}, expected {bundle.name}")
            return False
        try:
            hs = super().bound_ok(bundle, binding)
        except _TRANSPORT:
            return False
        if hs is None:
            self.log(f"fortigate: read-back ok ({binding.get('type')} {binding.get('name', '')} -> {cur}); no listener to handshake")
            return True
        return hs

    def rollback(self, prev, binding):
        """Undo a bind. With a previous certificate, rebind it. A test ssl-ssh-profile that ACR created (prev None) is
        deleted, so the imported certificate is no longer referenced and can be removed."""
        if binding.get("type") == "user-peer":
            if prev and prev.startswith("ca:"):
                self._json(self._req("PUT", f"/api/v2/cmdb/user/peer/{binding['name']}", json={"ca": prev[3:]}), "restore user peer CA")
                self.log(f"fortigate: rollback user peer {binding['name']} CA -> {prev[3:]}")
            elif binding.get("create"):
                self.guard_name(binding["name"])
                self._json(self._req("DELETE", f"/api/v2/cmdb/user/peer/{binding['name']}"), "delete ACR user peer")
                self.log(f"fortigate: deleted ACR-created user peer {binding['name']}")
            self.commit("ACR rollback")
            return
        if prev:
            self.bind(prev, binding)
            self.commit("ACR rollback")
            return
        if binding.get("type") == "ssl-ssh-profile" and binding.get("create"):
            self.guard_name(binding["name"])
            self._json(self._req("DELETE", f"/api/v2/cmdb/firewall/ssl-ssh-profile/{binding['name']}"), "delete ACR test profile")
            self.log(f"fortigate: deleted ACR-created profile {binding['name']}")
            self.commit("ACR rollback")
            return
        raise AdapterError("nothing recorded to roll back to")

    def remove(self, name):
        self.guard_name(name)
        self._json(self._req("DELETE", f"/api/v2/cmdb/vpn.certificate/local/{name}"), f"delete {name}")
        self.log(f"fortigate: deleted {name}")

    def inventory(self):
        from .base import pem_row
        rows = []
        g = self._req("GET", "/api/v2/cmdb/system/global").json().get("results", {})
        used: dict[str, list[str]] = {}
        used.setdefault(g.get("admin-server-cert"), []).append("admin-gui")
        r = self._req("GET", "/api/v2/cmdb/vpn.ssl/settings")
        if r.status_code < 400:
            used.setdefault(r.json().get("results", {}).get("servercert"), []).append("sslvpn")
        r = self._req("GET", "/api/v2/cmdb/firewall/ssl-ssh-profile")
        if r.status_code < 400:
            for prof in r.json().get("results", []):
                for sc in prof.get("server-cert") or []:
                    used.setdefault(sc.get("name"), []).append(f"ssl-ssh-profile:{prof.get('name')}")
        r = self._req("GET", "/api/v2/cmdb/vpn.ipsec/phase1-interface")
        if r.status_code < 400:
            for p1 in r.json().get("results", []):
                for c in p1.get("certificate") or []:
                    used.setdefault(c.get("name"), []).append(f"ipsec-phase1:{p1.get('name')}")
        for e in self._json(self._req("GET", "/api/v2/cmdb/vpn.certificate/local"), "list local")["results"]:
            pem = self._download(e["name"])
            row = pem_row(e["name"], pem) if pem else {"name": e["name"], "error": "no certificate body"}
            row.update(has_key=True, ca=False, used_by=used.get(e["name"], []), source=e.get("source", ""), q_ref=e.get("q_ref"))
            rows.append(row)
        if self.settings.get("inventory_cas"):
            for e in self._json(self._req("GET", "/api/v2/cmdb/vpn.certificate/ca"), "list ca")["results"]:
                rows.append(pem_row(e["name"], e.get("ca", ""), has_key=False, ca=True, used_by=[], source=e.get("source", "")))
        return rows


def _issued_by(cert, ca) -> bool:
    """Signature check (same subject name is not enough: two lab roots can share a CN)."""
    try:
        cert.verify_directly_issued_by(ca)
        return True
    except Exception:
        return False

"""F5 BIG-IP (TMOS 15-17) over iControl REST.

Install: upload files to /mgmt/shared/file-transfer/uploads/<file> (lands in /var/config/rest/downloads),
         then POST /mgmt/tm/sys/crypto/cert and /key {"command":"install","from-local-file":...}.
         Intermediates are installed as <name>-chain.
Check:   GET /mgmt/tm/sys/crypto/cert/~<partition>~<name>  -> "fingerprint": "SHA256/AA:BB:..."
Bind:    client-ssl profile certKeyChain (PATCH /mgmt/tm/ltm/profile/client-ssl/~Common~<profile>)
Commit:  POST /mgmt/tm/sys/config {"command":"save"}  (BIG-IP applies changes immediately; save persists them)
"""
import time
import httpx

from ..cryptopolicy import client_context

from .base import Adapter, AdapterError, Capability


class BigIP(Adapter):
    cap = Capability(
        kind="f5", label="F5 BIG-IP", status="live-verified", bindings=["client-ssl", "server-ssl", "cert-references"],
        creds=["username", "password"],
        limitations=[
            "BIG-IP has no built-in ACME client for traffic certificates (only via iRules/scripts or BIG-IP Next). ACR covers that.",
            "Uploaded files stay in /var/config/rest/downloads until removed; ACR removes them with util/bash (needs an Administrator role with tmsh/bash), or leaves them if bash is not allowed.",
            "Binding 'server-ssl' (BIG-IP's client certificate toward pool members): create=true makes a new profile from /Common/serverssl; otherwise cert/key/chain are swapped in place; rollback restores the previous cert/key/chain exactly (including a built-in pair such as default.crt + default.key) or deletes the ACR-created profile.",
            "Changing a client-ssl profile affects new connections on every virtual server using it, immediately.",
            "HA pairs: run ACR against the active unit and let config-sync carry the change (sync is not automated yet).",
            "Management GUI certificate (httpd) is not rotated by this adapter.",
        ])

    def _c(self):
        if not hasattr(self, "_cl"):
            base = f"https://{self.host}:{self.port or 443}"
            c = httpx.Client(base_url=base, verify=client_context(self.verify_tls), timeout=120)
            r = c.post("/mgmt/shared/authn/login", json={"username": self.creds.get("username"), "password": self.creds.get("password"),
                                                         "loginProviderName": self.settings.get("login_provider", "tmos")})
            if r.status_code != 200:
                raise AdapterError(f"BIG-IP login failed (HTTP {r.status_code})")
            self._tok = r.json()["token"]["token"]
            c.headers["X-F5-Auth-Token"] = self._tok
            self._cl = c
        return self._cl

    @property
    def part(self):
        return self.settings.get("partition", "Common")

    def _j(self, r, what):
        if r.status_code >= 400:
            try:
                msg = r.json().get("message", "")
            except Exception:
                msg = r.text[:200]
            raise AdapterError(f"{what}: HTTP {r.status_code} {msg}")
        return r.json() if r.content else {}

    def preflight(self):
        c = self._c()
        v = self._j(c.get("/mgmt/tm/sys/version"), "version")
        e = next(iter(v.get("entries", {}).values()), {}).get("nestedStats", {}).get("entries", {})
        g = self._j(c.get("/mgmt/tm/sys/global-settings"), "global-settings")
        out = {"hostname": g.get("hostname", ""), "version": e.get("Version", {}).get("description", ""),
               "model": e.get("Product", {}).get("description", "")}
        self.log(f"f5: {out['hostname']} {out['model']} {out['version']}")
        ha = self.ha_info()
        out["ha"] = ha
        self.log(f"f5: failover {ha['failover']} sync {ha['sync_status']} groups {[g['name'] for g in ha['groups']] or 'none'}")
        if ha["groups"] and ha["failover"] == "STANDBY" and not self.settings.get("allow_standby"):
            raise AdapterError("this BIG-IP is the STANDBY unit of a sync-failover group; deploy to the ACTIVE unit")
        return out

    # --- HA / config-sync -----------------------------------------------------------------------------
    def ha_info(self) -> dict:
        c = self._c()
        def desc(path):
            try:
                j = self._j(c.get(path), path)
            except AdapterError:
                return ""
            for v in (j.get("entries") or {}).values():
                ent = v.get("nestedStats", {}).get("entries", {})
                for k in ("status", "color", "summary"):
                    if ent.get(k, {}).get("description"):
                        return ent[k]["description"]
            return ""
        try:
            dgs = self._j(c.get("/mgmt/tm/cm/device-group"), "device groups").get("items", [])
        except AdapterError:
            dgs = []
        groups = [{"name": g["name"], "type": g.get("type"), "auto_sync": g.get("autoSync") == "enabled"} for g in dgs
                  if g.get("type") in ("sync-failover", "sync-only") and g.get("name") not in ("device_trust_group", "gtm", "datasync-global-dg")]
        return {"failover": desc("/mgmt/tm/cm/failover-status").upper(), "sync_status": desc("/mgmt/tm/cm/sync-status"), "groups": groups}

    def config_sync(self, timeout=180):
        ha = self.ha_info()
        todo = [g["name"] for g in ha["groups"] if not g["auto_sync"]]
        if not ha["groups"]:
            return ha
        for g in todo:
            self.log(f"f5: config-sync to-group {g}")
            self._j(self._c().post("/mgmt/tm/cm", json={"command": "run", "utilCmdArgs": f"config-sync to-group {g}"}), "config-sync")
        deadline = time.time() + timeout
        while time.time() < deadline:
            ha = self.ha_info()
            if ha["sync_status"].lower() in ("in sync", "standalone"):
                self.log(f"f5: device group sync status {ha['sync_status']}")
                return ha
            time.sleep(5)
        raise AdapterError(f"BIG-IP config sync did not reach In Sync within {timeout}s (status: {ha['sync_status']})")

    def _upload(self, fname, data: bytes):
        r = self._c().post(f"/mgmt/shared/file-transfer/uploads/{fname}", content=data,
                           headers={"Content-Type": "application/octet-stream", "Content-Range": f"0-{len(data) - 1}/{len(data)}"})
        self._j(r, f"upload {fname}")
        return f"/var/config/rest/downloads/{fname}"

    def install(self, bundle):
        c = self._c()
        n = bundle.name
        files = [(f"{n}.crt", bundle.cert_pem, "cert", n), (f"{n}.key", bundle.key_pem_traditional(), "key", n)]
        if bundle.chain_pem:
            files.append((f"{n}-chain.crt", bundle.chain_pem, "cert", f"{n}-chain"))
        try:
            for fname, data, typ, obj in files:
                path = self._upload(fname, data)
                self._j(c.post(f"/mgmt/tm/sys/crypto/{typ}", json={"command": "install", "name": f"/{self.part}/{obj}", "from-local-file": path}),
                        f"install {typ} {obj}")
            self.log(f"f5: installed cert/key {n}{' + chain' if bundle.chain_pem else ''}")
        finally:
            self._cleanup_uploads(n)

    # --- device-side key generation -------------------------------------------------------------------
    def device_csr(self, name, cn, names, key_type) -> bytes:
        """`create sys crypto key ... gen-csr`: BIG-IP makes the key and CSR; the key never leaves the box."""
        if key_type in ("rsa2048", "rsa4096"):
            # TMOS only accepts RSA 1024/2048/4096 (rsa3072 -> "invalid property value")
            kt = f"key-type rsa-private key-size {int(key_type[3:])}"
        elif key_type in ("ec256", "ec384"):
            kt = f"key-type ec-private curve-name {'prime256v1' if key_type == 'ec256' else 'secp384r1'}"
        else:
            raise AdapterError(f"key type {key_type} cannot be generated on BIG-IP")
        import re as _re
        for n in [cn] + list(names):
            if not _re.fullmatch(r"[A-Za-z0-9*.-]{1,253}", n) or not _re.fullmatch(r"[A-Za-z0-9._-]{1,64}", name):
                raise AdapterError(f"refusing unsafe name {n!r}")
        san = ",".join(f"DNS:{n}" for n in names)
        obj = f"/{self.part}/{name}"
        cmd = (f"tmsh create sys crypto key {obj} {kt} gen-csr common-name {cn} subject-alternative-name \\\"{san}\\\" && "
               f"tmsh list sys crypto csr {obj}")
        r = self._j(self._c().post("/mgmt/tm/util/bash", json={"command": "run", "utilCmdArgs": f"-c \"{cmd}\""}), "gen-csr")
        out = r.get("commandResult", "")
        m = _re.search(r"-----BEGIN CERTIFICATE REQUEST-----.+?-----END CERTIFICATE REQUEST-----", out, _re.S)
        if not m:
            raise AdapterError(f"BIG-IP did not return a CSR: {out[-200:]}")
        self.log(f"f5: generated key + CSR {obj} on the device ({key_type})")
        return m.group(0).encode() + b"\n"

    def install_signed(self, bundle):
        c, n = self._c(), bundle.name
        files = [(f"{n}.crt", bundle.cert_pem, n)]
        if bundle.chain_pem:
            files.append((f"{n}-chain.crt", bundle.chain_pem, f"{n}-chain"))
        try:
            for fname, data, obj in files:
                path = self._upload(fname, data)
                self._j(c.post("/mgmt/tm/sys/crypto/cert", json={"command": "install", "name": f"/{self.part}/{obj}", "from-local-file": path}), f"install cert {obj}")
            self.log(f"f5: installed signed cert {n} onto the device key{' + chain' if bundle.chain_pem else ''}")
        finally:
            self._cleanup_uploads(n)

    def _cleanup_uploads(self, n):
        r = self._c().post("/mgmt/tm/util/bash", json={"command": "run", "utilCmdArgs": f"-c 'rm -f /var/config/rest/downloads/{n}.crt /var/config/rest/downloads/{n}.key /var/config/rest/downloads/{n}-chain.crt'"})
        if r.status_code >= 400:
            self.log("f5: could not remove uploaded files (no bash access); they stay in /var/config/rest/downloads")

    def installed_ok(self, bundle):
        r = self._c().get(f"/mgmt/tm/sys/crypto/cert/~{self.part}~{bundle.name}")
        if r.status_code != 200:
            return False
        fp = (r.json().get("fingerprint") or "").replace("SHA256/", "").replace(":", "").lower()
        k = self._c().get(f"/mgmt/tm/sys/crypto/key/~{self.part}~{bundle.name}")
        return fp == bundle.sha256 and k.status_code == 200

    def _clientssl_all(self):
        return self._j(self._c().get("/mgmt/tm/ltm/profile/client-ssl"), "list client-ssl").get("items", [])

    def _bind_refs(self, name, binding):
        """Every client-ssl profile (any partition) whose cert-key-chain uses the old cert moves to the new one.
        Other chain entries in the same profile (e.g. an ECDSA + RSA pair, or other SNI certs) are kept."""
        import json as _j
        olds = {c for c in (binding.get("match_cert"), binding.get("_current")) if c and c != name}
        if not olds:
            raise AdapterError("cert-references needs binding.match_cert on the first deploy")
        chain = f"/{self.part}/{name}-chain" if self.installed_chain(name) else None
        hit = []
        for p in self._clientssl_all():
            ckc = p.get("certKeyChain") or []
            if not any((e.get("cert") or "").split("/")[-1] in olds for e in ckc):
                continue
            new = []
            for e in ckc:
                if (e.get("cert") or "").split("/")[-1] in olds:
                    e2 = {"name": e.get("name", "default"), "cert": f"/{self.part}/{name}", "key": f"/{self.part}/{name}"}
                    if chain:
                        e2["chain"] = chain
                    new.append(e2)
                else:
                    new.append({k: e[k] for k in ("name", "cert", "key", "chain", "passphrase") if e.get(k)})
            path = p["fullPath"].replace("/", "~")
            self._j(self._c().patch(f"/mgmt/tm/ltm/profile/client-ssl/{path}", json={"certKeyChain": new}), f"update {p['fullPath']}")
            hit.append([p["fullPath"], [{k: e[k] for k in ("name", "cert", "key", "chain") if e.get(k)} for e in ckc]])
            self.log(f"f5: {p['fullPath']} -> {name}")
        if not hit:
            raise AdapterError(f"no client-ssl profile uses {sorted(olds)}")
        self._last_refs = [h[0] for h in hit]
        return _j.dumps({"refs": hit})

    def rollback(self, prev, binding):
        import json as _j
        if binding.get("type") == "cert-references":
            for path, ckc in (_j.loads(prev) if prev else {"refs": []})["refs"]:
                self._j(self._c().patch(f"/mgmt/tm/ltm/profile/client-ssl/{path.replace('/', '~')}", json={"certKeyChain": ckc}), f"restore {path}")
                self.log(f"f5: rollback {path}")
        elif binding.get("type") == "server-ssl" and not prev and binding.get("create"):
            self.guard_name(binding["name"])
            self._j(self._c().delete(f"/mgmt/tm/ltm/profile/server-ssl/~{self.part}~{binding['name']}"), "delete ACR server-ssl")
            self.log(f"f5: deleted ACR-created server-ssl {binding['name']}")
        elif prev:
            self.bind(prev, binding)
        else:
            return
        self.commit("ACR rollback")

    def bound_ok(self, bundle, binding):
        if binding.get("type") == "server-ssl":
            got = self._server_ssl_cert(binding["name"])
            self.log(f"f5: server-ssl {binding['name']} read-back -> {got}")
            if got != bundle.name:
                return False
        if binding.get("type") == "cert-references" and getattr(self, "_last_refs", None):
            cur = {p["fullPath"]: p for p in self._clientssl_all()}
            bad = [x for x in self._last_refs if not any((e.get("cert") or "").endswith("/" + bundle.name) for e in cur[x].get("certKeyChain") or [])]
            self.log(f"f5: {len(self._last_refs) - len(bad)}/{len(self._last_refs)} client-ssl profiles use {bundle.name}")
            if bad:
                return False
        return super().bound_ok(bundle, binding)

    def virtual_servers(self) -> list[dict]:
        """VIP discovery: virtual server -> client-ssl / server-ssl profiles -> cert/key/chain, with SNI settings and expiry."""
        import datetime as _dt
        c = self._c()
        certs = {}
        for e in self._j(c.get("/mgmt/tm/sys/file/ssl-cert"), "list certs").get("items", []):
            exp = e.get("expirationDate")
            certs[e.get("fullPath") or f"/{e.get('partition', 'Common')}/{e['name']}"] = {
                "subject": e.get("subject", ""), "not_after": _dt.datetime.fromtimestamp(int(exp), _dt.timezone.utc).isoformat() if exp else "",
                "sha256": (e.get("fingerprint") or "").replace("SHA256/", "").replace(":", "").lower()}
        cssl = {p["fullPath"]: p for p in self._clientssl_all()}
        sssl = {p["fullPath"]: p for p in self._j(c.get("/mgmt/tm/ltm/profile/server-ssl"), "list server-ssl").get("items", [])}
        out = []
        for v in self._j(c.get("/mgmt/tm/ltm/virtual", params={"expandSubcollections": "true"}), "list virtual").get("items", []):
            profs = (v.get("profilesReference") or {}).get("items", [])
            row = {"name": v["name"], "partition": v.get("partition", ""), "full_path": v.get("fullPath", ""),
                   "destination": (v.get("destination") or "").split("/")[-1], "description": v.get("description", ""),
                   "enabled": "disabled" not in v, "client_ssl": [], "server_ssl": []}
            for pr in profs:
                fp = pr.get("fullPath") or f"/{pr.get('partition', 'Common')}/{pr['name']}"
                if fp in cssl:
                    p = cssl[fp]
                    for e in p.get("certKeyChain") or []:
                        cp = e.get("cert") or ""
                        row["client_ssl"].append({"profile": fp, "cert": cp, "chain": e.get("chain"), "server_name": p.get("serverName", "none"),
                                                  "sni_default": p.get("sniDefault", "false") == "true", **certs.get(cp, {})})
                elif fp in sssl:
                    p = sssl[fp]
                    row["server_ssl"].append({"profile": fp, "cert": p.get("cert", "none"), "server_name": p.get("serverName", "none")})
            out.append(row)
        return out

    def discover_bindings(self) -> list[dict]:
        rows = []
        for v in self.virtual_servers():
            for cs in v["client_ssl"]:
                rows.append({"type": "client-ssl", "name": cs["profile"], "certificate": cs["cert"], "not_after": cs.get("not_after", ""),
                             "used_by": [f"virtual {v['full_path']} {v['destination']}" + (f" (SNI {cs['server_name']}{', default' if cs['sni_default'] else ''})" if cs["server_name"] not in ("none", None) or cs["sni_default"] else "")]})
        return rows

    def bind(self, name, binding):
        if binding.get("type") == "cert-references":
            return self._bind_refs(name, binding)
        if binding.get("type") == "server-ssl":
            return self._bind_serverssl(name, binding)
        if binding.get("type") != "client-ssl":
            return super().bind(name, binding)
        c, p = self._c(), binding["name"]
        r = c.get(f"/mgmt/tm/ltm/profile/client-ssl/~{self.part}~{p}")
        chain = f"/{self.part}/{name}-chain" if self.installed_chain(name) else None
        ckc = [{"name": "default", "cert": f"/{self.part}/{name}", "key": f"/{self.part}/{name}", **({"chain": chain} if chain else {})}]
        if r.status_code == 404:
            if not binding.get("create"):
                raise AdapterError(f"client-ssl profile '{p}' does not exist")
            self._j(c.post("/mgmt/tm/ltm/profile/client-ssl", json={"name": p, "partition": self.part, "defaultsFrom": "/Common/clientssl",
                                                                     "description": "ACR managed", "certKeyChain": ckc}), "create client-ssl")
            prev = None
        else:
            cur = self._j(r, "read client-ssl")
            prev_chain = (cur.get("certKeyChain") or [{}])[0]
            prev = (prev_chain.get("cert") or "").split("/")[-1] or None
            self._j(c.patch(f"/mgmt/tm/ltm/profile/client-ssl/~{self.part}~{p}", json={"certKeyChain": ckc}), "update client-ssl")
        self.log(f"f5: client-ssl {p} -> {name} (was {prev})")
        return prev

    def _ssl_snapshot(self, prev):
        """Parse a stored server-ssl rollback value: JSON {cert,key,chain} or a legacy cert object name."""
        import json as _j
        if not prev:
            return None
        if isinstance(prev, dict) and "cert" in prev:
            return prev
        s = str(prev).strip()
        if s.startswith("{"):
            try:
                d = _j.loads(s)
            except Exception:
                d = None
            if isinstance(d, dict) and d.get("cert"):
                return d
        return None

    def _crypto_exists(self, typ, name):
        leaf = name.split("/")[-1]
        r = self._c().get(f"/mgmt/tm/sys/crypto/{typ}/~{self.part}~{leaf}")
        return r.status_code == 200

    def _serverssl_body(self, name):
        """Build cert/key/chain for a server-ssl profile.

        ACR objects use the same name for cert and key. Built-in and GUI-imported files often
        use default.crt + default.key. A rollback snapshot records the exact trio so we do not
        guess; a legacy prev_binding that is only a cert name still has to be resolved.
        """
        snap = self._ssl_snapshot(name)
        if snap:
            return {"cert": snap.get("cert") or "none", "key": snap.get("key") or "none",
                    "chain": snap.get("chain") or "none"}
        leaf = name.split("/")[-1]
        cert = name if str(name).startswith("/") else f"/{self.part}/{leaf}"
        key = cert
        if not self._crypto_exists("key", leaf) and leaf.endswith(".crt"):
            alt = leaf[:-4] + ".key"
            if self._crypto_exists("key", alt):
                key = f"/{self.part}/{alt}"
        chain = f"/{self.part}/{leaf}-chain" if self.installed_chain(leaf) else "none"
        return {"cert": cert, "key": key, "chain": chain}

    def _bind_serverssl(self, name, binding):
        """Server-SSL profile (BIG-IP as a TLS client to pool members that ask for a client certificate). New placement:
        create=true makes it from /Common/serverssl; rotation: cert/key/chain swapped in place. Returns a snapshot of
        the previous cert/key/chain (JSON) so rollback can restore a built-in pair such as default.crt + default.key."""
        import json as _j
        c, p = self._c(), binding["name"]
        r = c.get(f"/mgmt/tm/ltm/profile/server-ssl/~{self.part}~{p}")
        body = self._serverssl_body(name)
        if r.status_code == 404:
            if not binding.get("create"):
                raise AdapterError(f"server-ssl profile '{p}' does not exist")
            self._j(c.post("/mgmt/tm/ltm/profile/server-ssl", json={"name": p, "partition": self.part, "defaultsFrom": "/Common/serverssl",
                                                                     "description": "ACR managed", **body}), "create server-ssl")
            prev = None
        else:
            cur = self._j(r, "read server-ssl")
            prev = _j.dumps({"cert": cur.get("cert") or "none", "key": cur.get("key") or "none",
                             "chain": cur.get("chain") or "none"})
            self._j(c.patch(f"/mgmt/tm/ltm/profile/server-ssl/~{self.part}~{p}", json=body), "update server-ssl")
        shown = body["cert"].split("/")[-1]
        self.log(f"f5: server-ssl {p} -> {shown} (was {prev})")
        return prev

    def _server_ssl_cert(self, p):
        r = self._c().get(f"/mgmt/tm/ltm/profile/server-ssl/~{self.part}~{p}")
        return (r.json().get("cert") or "").split("/")[-1] if r.status_code == 200 else None

    def installed_chain(self, name):
        return self._c().get(f"/mgmt/tm/sys/crypto/cert/~{self.part}~{name}-chain").status_code == 200

    def commit(self, note=""):
        self._j(self._c().post("/mgmt/tm/sys/config", json={"command": "save"}), "save config")
        self.log("f5: config saved")
        if self.settings.get("config_sync", True):
            self.config_sync()

    def remove(self, name):
        self.guard_name(name)
        c = self._c()
        for path in (f"cert/~{self.part}~{name}", f"key/~{self.part}~{name}", f"cert/~{self.part}~{name}-chain"):
            r = c.delete(f"/mgmt/tm/sys/crypto/{path}")
            if r.status_code not in (200, 404):
                self._j(r, f"delete {path}")
        self.log(f"f5: deleted {name}")

    def inventory(self):
        import datetime as _dt
        c = self._c()
        prof = self._j(c.get("/mgmt/tm/ltm/profile/client-ssl"), "list client-ssl").get("items", [])
        used = {}
        for p in prof:
            for ck in p.get("certKeyChain") or []:
                used.setdefault((ck.get("cert") or "").split("/")[-1], []).append(f"client-ssl {p['name']}")
        rows = []
        for e in self._j(c.get("/mgmt/tm/sys/file/ssl-cert"), "list certs").get("items", []):
            exp = e.get("expirationDate")
            kt = (e.get("keyType") or "").replace("-public", "")
            key = f"EC {e.get('certificateKeyCurveName', '')}" if kt == "ec" else (f"RSA-{e.get('certificateKeySize', '')}" if kt == "rsa" else kt)
            rows.append({"name": e.get("fullPath") or e["name"], "subject": e.get("subject", ""), "issuer": e.get("issuer", ""),
                         "sans": [x.strip()[4:] for x in (e.get("subjectAlternativeName") or "").split(",") if x.strip().startswith("DNS:")],
                         "not_after": _dt.datetime.fromtimestamp(int(exp), _dt.timezone.utc).isoformat() if exp else e.get("expirationString", ""),
                         "sha256": (e.get("fingerprint") or "").replace("SHA256/", "").replace(":", "").lower(),
                         "serial": (e.get("serialNumber") or "").replace(":", ""),
                         "ca": e.get("isBundle", "false") == "true" or e["name"].endswith("ca-bundle.crt"),
                         "has_key": None, "used_by": used.get(e["name"], []),
                         "partition": e.get("partition", ""), "key": key, "sig": ""})
        return rows

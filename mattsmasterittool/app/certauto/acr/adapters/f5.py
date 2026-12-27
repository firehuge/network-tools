from ._ssh_chan import exec_validated_ssh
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
        kind="f5", label="F5 BIG-IP", status="live-verified", bindings=["client-ssl", "server-ssl", "cert-references", "httpd"],
        creds=["username", "password"],
        limitations=[
            "BIG-IP has no built-in ACME client for traffic certificates (only via iRules/scripts or BIG-IP Next). ACR covers that.",
            "Uploaded files stay in /var/config/rest/downloads until removed; ACR removes them with util/bash (needs an Administrator role with tmsh/bash), or leaves them if bash is not allowed.",
            "Binding 'server-ssl' (BIG-IP's client certificate toward pool members): create=true makes a new profile from /Common/serverssl; otherwise cert/key/chain are swapped in place; rollback restores the previous cert/key/chain exactly (including a built-in pair such as default.crt + default.key) or deletes the ACR-created profile.",
            "Changing a client-ssl profile affects new connections on every virtual server using it, immediately.",
            "HA pairs: run ACR against the active unit and let config-sync carry the change (sync is not automated yet).",
            "Binding 'httpd' (alias 'management') is the Configuration utility / iControl REST certificate: the cert and key are staged under /config/httpd/conf/ssl.crt and ssl.key, sys httpd ssl-certfile and ssl-certkeyfile are pointed at them together, and httpd is restarted. Rollback restores the previous paths. If management HTTPS does not return, ACR restores the previous certificate (over SSH if REST is down) and restarts httpd. SSH is not changed.",
        ])

    def _c(self):
        if not hasattr(self, "_cl"):
            base = f"https://{self.host}:{self.port or 443}"
            kw = {"base_url": base, "verify": client_context(self.verify_tls), "timeout": 120}
            if getattr(self, "_httpx_transport", None) is not None:
                kw["transport"] = self._httpx_transport
            c = httpx.Client(**kw)
            r = c.post("/mgmt/shared/authn/login", json={"username": self.creds.get("username"), "password": self.creds.get("password"),
                                                         "loginProviderName": self.settings.get("login_provider", "tmos")})
            if r.status_code != 200:
                try:
                    msg = (r.json() or {}).get("message") or ""
                except Exception:
                    msg = (r.text or "")[:200]
                raise AdapterError(f"BIG-IP login failed (HTTP {r.status_code} {msg})".rstrip())
            tok = r.json()["token"]
            self._tok = tok["token"]
            self._tok_name = tok.get("name")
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
            self._httpd_stage_files(bundle)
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
            self._httpd_stage_files(bundle)
        finally:
            self._cleanup_uploads(n)

    def _cleanup_uploads(self, n):
        r = self._c().post("/mgmt/tm/util/bash", json={"command": "run", "utilCmdArgs": f"-c 'rm -f /var/config/rest/downloads/{n}.crt /var/config/rest/downloads/{n}.key /var/config/rest/downloads/{n}-chain.crt /var/config/rest/downloads/{n}.httpd.crt /var/config/rest/downloads/{n}.httpd.key /var/config/rest/downloads/{n}.httpd-chain.crt'"})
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
        elif binding.get("type") in ("httpd", "management"):
            self._restore_httpd(prev)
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
        if binding.get("type") in ("httpd", "management"):
            return self._httpd_bound_ok(bundle, binding)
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

    # --- management GUI (httpd) -------------------------------------------------------------------
    _HTTPD_CERT_PREFIXES = ("/config/httpd/conf/ssl.crt/", "/etc/httpd/conf/ssl.crt/", "conf/ssl.crt/")
    _HTTPD_KEY_PREFIXES = ("/config/httpd/conf/ssl.key/", "/etc/httpd/conf/ssl.key/", "conf/ssl.key/")

    def _httpd_safe(self, name):
        import re as _re
        leaf = (name or "").split("/")[-1]
        if not _re.fullmatch(r"[A-Za-z0-9._-]{1,200}", leaf):
            raise AdapterError(f"refusing unsafe httpd object name {leaf!r}")
        if leaf in ("server.crt", "server.key"):
            raise AdapterError("refusing to overwrite the default httpd file names server.crt/server.key")
        return leaf

    def _httpd_path_ok(self, path, kind):
        prefixes = self._HTTPD_CERT_PREFIXES if kind != "key" else self._HTTPD_KEY_PREFIXES
        return path == "none" or any(str(path).startswith(p) for p in prefixes)

    def _bash(self, cmd):
        r = self._c().post("/mgmt/tm/util/bash", json={"command": "run", "utilCmdArgs": f"-c {__import__('json').dumps(cmd)}"})
        self._j(r, "bash")
        return (r.json() or {}).get("commandResult", "") if r.content else ""

    def _logout_token(self):
        cl, name = getattr(self, "_cl", None), getattr(self, "_tok_name", None)
        if cl is None or not name:
            return
        try:
            cl.delete(f"/mgmt/shared/authz/tokens/{name}")
        except Exception:
            pass

    def _reset_client(self):
        self._logout_token()
        cl = getattr(self, "_cl", None)
        if cl is not None:
            try:
                cl.close()
            except Exception:
                pass
            del self._cl
        self._tok = None
        self._tok_name = None

    def _httpd_current(self):
        j = self._j(self._c().get("/mgmt/tm/sys/httpd"), "read httpd")
        return {"sslCertfile": j.get("sslCertfile") or "/etc/httpd/conf/ssl.crt/server.crt",
                "sslCertkeyfile": j.get("sslCertkeyfile") or "/etc/httpd/conf/ssl.key/server.key",
                "sslCertchainfile": j.get("sslCertchainfile") or "none"}

    def _httpd_paths_for(self, name, chain=False):
        leaf = self._httpd_safe(name)
        return {"sslCertfile": f"/config/httpd/conf/ssl.crt/{leaf}.crt",
                "sslCertkeyfile": f"/config/httpd/conf/ssl.key/{leaf}.key",
                "sslCertchainfile": f"/config/httpd/conf/ssl.crt/{leaf}-chain.crt" if chain else "none"}

    def _httpd_stage_files(self, bundle):
        """Copy the issued cert/key into the only directories sys httpd will accept.

        iControl REST cannot upload directly into /config/httpd/conf (K12522815); we upload
        to the REST download area and copy with util/bash (needs an Administrator with bash).
        The leaf file includes the chain so the Configuration utility presents a complete chain.
        """
        if not getattr(bundle, "key_pem", b"") and not callable(getattr(bundle, "key_pem_traditional", None)):
            return None
        try:
            key = bundle.key_pem_traditional()
        except Exception:
            return None
        if not key:
            return None
        leaf = self._httpd_safe(bundle.name)
        cert = bundle.cert_pem if isinstance(bundle.cert_pem, bytes) else bundle.cert_pem.encode()
        chain = bundle.chain_pem or b""
        if isinstance(chain, str):
            chain = chain.encode()
        full = cert + (b"" if cert.endswith(b"\n") else b"\n") + chain
        self._upload(f"{leaf}.httpd.crt", full)
        self._upload(f"{leaf}.httpd.key", key)
        cmd = (f"cp /var/config/rest/downloads/{leaf}.httpd.crt /config/httpd/conf/ssl.crt/{leaf}.crt"
               f" && cp /var/config/rest/downloads/{leaf}.httpd.key /config/httpd/conf/ssl.key/{leaf}.key"
               f" && chmod 644 /config/httpd/conf/ssl.crt/{leaf}.crt"
               f" && chmod 600 /config/httpd/conf/ssl.key/{leaf}.key")
        paths = self._httpd_paths_for(leaf, chain=bool(chain.strip()))
        if chain.strip():
            self._upload(f"{leaf}.httpd-chain.crt", chain)
            cmd += (f" && cp /var/config/rest/downloads/{leaf}.httpd-chain.crt /config/httpd/conf/ssl.crt/{leaf}-chain.crt"
                    f" && chmod 644 /config/httpd/conf/ssl.crt/{leaf}-chain.crt")
        self._bash(cmd)
        self.log(f"f5: staged httpd cert/key {leaf} under /config/httpd/conf")
        return paths

    def _httpd_parse(self, prev):
        import json as _j
        if not prev:
            return None
        if isinstance(prev, dict) and prev.get("sslCertfile"):
            return prev
        s = str(prev).strip()
        if s.startswith("{"):
            try:
                d = _j.loads(s)
            except Exception:
                return None
            if isinstance(d, dict) and d.get("sslCertfile"):
                return d
        return None

    def _apply_httpd_rest(self, snap):
        if not self._httpd_path_ok(snap["sslCertfile"], "cert") or not self._httpd_path_ok(snap["sslCertkeyfile"], "key"):
            raise AdapterError(f"httpd paths must be under /config/httpd/conf or /etc/httpd/conf: {snap}")
        chain = snap.get("sslCertchainfile") or "none"
        if chain != "none" and not self._httpd_path_ok(chain, "cert"):
            raise AdapterError(f"httpd chain path not allowed: {chain}")
        # Official path (K12522815): tmsh modify sys httpd rewrites conf.d/ssl.conf and restarts
        # httpd. A raw iControl PATCH can update the object without rewriting ssl.conf, which
        # leaves Apache on the previous SSLCertificateFile.
        cmd = (f"tmsh modify sys httpd ssl-certfile {snap['sslCertfile']} "
               f"ssl-certkeyfile {snap['sslCertkeyfile']} ssl-certchainfile {chain}")
        try:
            out = self._bash(cmd)
            if out and "syntax error" in out.lower():
                raise AdapterError(f"tmsh modify sys httpd failed: {out[-200:]}")
        except (AdapterError, httpx.HTTPError, OSError) as e:
            # A dropped REST session after a successful modify is expected (httpd restarts).
            # Do not delete the auth token *before* this call or the modify never runs.
            self.log(f"f5: tmsh httpd change dropped the REST session ({type(e).__name__}: {e}); will wait for it to return")
            self._reset_client()
            return
        self._reset_client()
        try:
            cur = self._httpd_current()
            self.log(f"f5: httpd read-back ssl-certfile={cur['sslCertfile']}")
        except (AdapterError, httpx.HTTPError, OSError):
            self._reset_client()

    def _httpd_pids_from(self, text):
        """PIDs of the Configuration utility httpd only (not httpd_sam / APM)."""
        pids = []
        for line in (text or "").splitlines():
            if "/usr/sbin/httpd -DTrafficShield" not in line:
                continue
            if "grep" in line or "awk" in line:
                continue
            parts = line.split()
            if len(parts) > 1 and parts[1].isdigit():
                pids.append(parts[1])
        return pids

    def _httpd_pids(self):
        return self._httpd_pids_from(self._bash("ps -ef") or "")

    def _httpd_running(self):
        out = (self._bash("bigstart status httpd") or "").lower()
        return "down" not in out and ("running" in out or "up" in out)

    def _restart_httpd(self, hard=False):
        """Recycle the Configuration utility. `tmsh modify sys httpd` already restarts it.
        A REST-driven bigstart stop can leave a stale pidfile and a down :443; recovery
        is done over SSH so it still works when management HTTPS is down."""
        if hard:
            self._reap_httpd_ssh()
            return
        try:
            self._bash("tmsh restart sys service httpd")
            self.log("f5: httpd restart requested")
        except (AdapterError, httpx.HTTPError, OSError) as e:
            self.log(f"f5: httpd restart not confirmed ({type(e).__name__}); will wait and use SSH if needed")
            self._reset_client()

    def _reap_httpd_and_start(self):
        """REST path used only when iControl is still up. Prefer _reap_httpd_ssh otherwise."""
        pids = self._httpd_pids()
        if pids:
            self._bash("kill -9 " + " ".join(pids))
            self.log("f5: reaped leftover management httpd process(es) so httpd can start")
        self._bash("bigstart start httpd")
        time.sleep(2)
        if not self._httpd_running():
            raise AdapterError("bigstart could not start management httpd")
        self.log("f5: httpd restart requested (hard)")

    def _reap_httpd_ssh(self):
        """Bring management httpd back over SSH without touching sshd."""
        try:
            st = self._ssh_exec("bash -c 'bigstart status httpd; ss -lntp | grep :443 || true; ps -ef'")
        except AdapterError as e:
            self.log(f"f5: SSH httpd status failed ({e})")
            st = ""
        pids = self._httpd_pids_from(st)
        down = "down" in st.lower() or ":443" not in st
        try:
            if pids and down:
                self._ssh_exec("bash -c 'kill -9 %s'" % " ".join(pids))
            self._ssh_exec("bash -c 'bigstart start httpd'")
            self.log("f5: httpd start requested over SSH")
        except AdapterError as e:
            self.log(f"f5: SSH httpd start failed ({e})")
            raise

    def _ssh_exec(self, command):
        """Emergency path when httpd/REST is down. Uses the same username/password; SSH itself is never reconfigured."""
        import paramiko
        user = self.creds.get("username") or self.creds.get("user")
        password = self.creds.get("password")
        if not user or not password:
            raise AdapterError("cannot fall back to SSH: no username/password in the device credentials")
        c = paramiko.SSHClient()
        try:
            from ....sshpin import apply as _pin   # MMIT: pin the host key on first use, refuse a changed key
            _pin(c, self.host, 22)
        except ImportError:   # standalone ACR (no MMIT app package): verify against system known_hosts
            c.load_system_host_keys()
            c.set_missing_host_key_policy(paramiko.RejectPolicy())
        c.connect(self.host, port=22, username=user, password=password, timeout=20,
                  banner_timeout=30, allow_agent=False, look_for_keys=False, auth_timeout=20)
        try:
            tried = []
            for cmd in (f"tmsh {command}", command):
                stdin, stdout, stderr = exec_validated_ssh(c, cmd, timeout=45)
                out = (stdout.read() or b"").decode("utf-8", "replace")
                err = (stderr.read() or b"").decode("utf-8", "replace")
                rc = stdout.channel.recv_exit_status()
                tried.append((cmd, rc, (out + err)[-200:]))
                if rc == 0 and "syntax error" not in (out + err).lower():
                    return out
            raise AdapterError(f"SSH command failed: {tried[-1][2] if tried else 'no output'}")
        finally:
            c.close()

    def _apply_httpd_ssh(self, snap):
        if not self._httpd_path_ok(snap["sslCertfile"], "cert") or not self._httpd_path_ok(snap["sslCertkeyfile"], "key"):
            raise AdapterError(f"httpd paths must be under /config/httpd/conf or /etc/httpd/conf: {snap}")
        chain = snap.get("sslCertchainfile") or "none"
        cmd = (f"modify sys httpd {{ ssl-certfile {snap['sslCertfile']} "
               f"ssl-certkeyfile {snap['sslCertkeyfile']} ssl-certchainfile {chain} }}")
        self._ssh_exec(cmd)
        # modify sys httpd already restarts httpd; only recover if it is down afterwards
        try:
            st = self._ssh_exec("bash -c 'bigstart status httpd'")
            if "down" in (st or "").lower():
                ps = self._ssh_exec("bash -c 'ps -ef'")
                pids = self._httpd_pids_from(ps)
                if pids:
                    self._ssh_exec("bash -c 'kill -9 %s'" % " ".join(pids))
                self._ssh_exec("bash -c 'bigstart start httpd'")
        except AdapterError as e:
            self.log(f"f5: SSH httpd status/start failed ({e})")
        self.log("f5: restored httpd cert over SSH and restarted httpd")
        self._reset_client()

    def _httpd_up(self, timeout=15):
        import socket as _so
        from .base import tls_leaf_info
        port = self.port or 443
        try:
            with _so.create_connection((self.host, port), timeout=min(timeout, 10)):
                pass
        except OSError:
            return None
        try:
            meta = tls_leaf_info(self.host, port, self.host, timeout=timeout)
        except OSError:
            return None
        self._reset_client()
        try:
            self._c()
        except (AdapterError, httpx.HTTPError, OSError):
            return None
        return meta

    def _httpd_file_sha(self, path):
        """SHA-256 of the DER leaf at an httpd cert path (empty string if unreadable)."""
        if not path or path == "none" or not self._httpd_path_ok(path, "cert"):
            return ""
        # quoted path is limited to the already-validated prefix + safe filename
        out = self._bash(f"openssl x509 -in {path} -outform DER 2>/dev/null | sha256sum") or ""
        return (out.strip().split() or [""])[0]

    def _httpd_files_present(self, snap):
        cert, key = snap.get("sslCertfile") or "", snap.get("sslCertkeyfile") or ""
        if not self._httpd_path_ok(cert, "cert") or not self._httpd_path_ok(key, "key"):
            raise AdapterError(f"httpd paths must be under /config/httpd/conf or /etc/httpd/conf: {snap}")
        out = self._bash(f"test -s {cert} && test -s {key} && echo OK") or ""
        if "OK" not in out:
            raise AdapterError(f"httpd cert/key files are missing on the device: {cert} {key}")

    def _wait_httpd(self, timeout=90, expect_sha256=None, not_sha256=None):
        """Wait until management HTTPS and REST are up. If expect_sha256 is set, the
        presented leaf must match it; if not_sha256 is set, the leaf must change away
        from the pre-change certificate. Returning on 'any cert' would treat a failed
        httpd reload as success."""
        deadline = time.time() + timeout
        last = None
        while time.time() < deadline:
            last = self._httpd_up()
            if last:
                sha = last["sha256"]
                if expect_sha256 and sha != expect_sha256:
                    self.log(f"f5: httpd TLS serial {last['serial']} sha256 {sha[:16]}... (waiting for new cert)")
                elif not_sha256 and sha == not_sha256:
                    self.log(f"f5: httpd still presents the previous certificate (serial {last['serial']}); waiting for reload")
                else:
                    self.log(f"f5: management HTTPS is back (serial {last['serial']}, sha256 {sha[:16]}...)")
                    return last
            time.sleep(3)
        return None

    def _apply_httpd(self, snap, prefer_ssh=False):
        if prefer_ssh:
            try:
                self._apply_httpd_ssh(snap)
                return
            except Exception as e:
                self.log(f"f5: SSH httpd apply failed ({type(e).__name__}); trying REST")
        try:
            self._apply_httpd_rest(snap)
        except Exception as e:
            self.log(f"f5: REST httpd apply failed ({type(e).__name__}); falling back to SSH")
            self._apply_httpd_ssh(snap)

    def _bind_httpd(self, name, binding):
        """Single-slot management GUI / iControl REST certificate. Returns a JSON snapshot of the previous
        ssl-certfile / ssl-certkeyfile / ssl-certchainfile. If 443 does not return the new certificate,
        the previous certificate is restored automatically (SSH if REST is down) before this raises."""
        import json as _j
        from .base import tls_leaf_info
        snap = self._httpd_parse(name)
        prev = self._httpd_current()
        new = snap or self._httpd_paths_for(name, chain=self.installed_chain(name.split("/")[-1]) if not snap else False)
        self.log(f"f5: httpd {prev['sslCertfile']} -> {new['sslCertfile']}")
        self._httpd_files_present(new)
        before = None
        try:
            before = tls_leaf_info(self.host, self.port or 443, self.host)
        except OSError:
            pass
        expected = self._httpd_file_sha(new["sslCertfile"])
        self._apply_httpd(new)
        wait = int(binding.get("verify_wait", 90))
        meta = self._wait_httpd(timeout=max(20, wait // 2), expect_sha256=expected or None,
                                not_sha256=None if expected else (before or {}).get("sha256"))
        if not meta and expected:
            self.log("f5: httpd still presenting the previous certificate; reaping leftover httpd and starting a clean process")
            try:
                self._restart_httpd(hard=True)
            except Exception as e:
                self.log(f"f5: hard httpd restart failed ({type(e).__name__}: {e})")
            meta = self._wait_httpd(timeout=wait, expect_sha256=expected,
                                    not_sha256=None if expected else (before or {}).get("sha256"))
        if not meta:
            self.log("f5: management HTTPS did not present the new certificate; restoring the previous httpd certificate")
            try:
                self._apply_httpd(prev, prefer_ssh=True)
                self._wait_httpd(timeout=wait, expect_sha256=self._httpd_file_sha(prev["sslCertfile"]) or None)
            except Exception as e:
                self.log(f"f5: auto-rollback of httpd failed ({type(e).__name__}: {e})")
            raise AdapterError("management HTTPS did not present the new certificate after the httpd change; previous certificate restored")
        return _j.dumps(prev)

    def _restore_httpd(self, prev):
        snap = self._httpd_parse(prev)
        if not snap:
            raise AdapterError("no previous httpd certificate snapshot to restore")
        self._httpd_files_present(snap)
        expected = self._httpd_file_sha(snap["sslCertfile"])
        self._apply_httpd(snap)
        if not self._wait_httpd(timeout=90, expect_sha256=expected or None):
            self.log("f5: REST wait after httpd rollback failed; trying SSH + hard restart")
            self._apply_httpd(snap, prefer_ssh=True)
            self._restart_httpd(hard=True)
            if not self._wait_httpd(timeout=90, expect_sha256=expected or None):
                raise AdapterError("management HTTPS did not return after httpd rollback")
        self.log(f"f5: httpd restored {snap['sslCertfile']}")

    def _httpd_bound_ok(self, bundle, binding):
        from .base import tls_leaf_info
        try:
            cur = self._httpd_current()
        except (AdapterError, httpx.HTTPError, OSError):
            return False
        leaf = self._httpd_safe(bundle.name)
        if not (cur["sslCertfile"] or "").endswith(f"/{leaf}.crt"):
            self.log(f"f5: httpd read-back {cur['sslCertfile']} (want {leaf}.crt)")
            return False
        try:
            meta = tls_leaf_info(self.host, int(binding.get("verify_port") or self.port or 443),
                                 binding.get("sni") or self.host)
        except OSError:
            return False
        self.log(f"f5: httpd TLS serial {meta['serial']} sha256 {meta['sha256'][:16]}... subject {meta['subject']}")
        return meta["sha256"] == bundle.sha256

    def bind(self, name, binding):
        if binding.get("type") in ("httpd", "management"):
            return self._bind_httpd(name, binding)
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
        try:
            h = self._httpd_current()
            for path in (h.get("sslCertfile"), h.get("sslCertchainfile")):
                leaf = (path or "").split("/")[-1]
                if leaf and leaf not in ("none",):
                    used.setdefault(leaf, []).append("httpd")
                    if leaf.endswith(".crt"):
                        used.setdefault(leaf[:-4], []).append("httpd")
        except Exception:
            pass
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

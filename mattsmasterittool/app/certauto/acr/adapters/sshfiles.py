"""Any Linux/Unix host or appliance that reads PEM files: write files over SFTP, run a reload command.
Ubiquiti UniFi OS consoles use this with their file paths (see UniFi below)."""
import base64
import posixpath
import shlex

from .base import Adapter, AdapterError, Capability, pem_row
from .sshcli import SSH


class SshFiles(Adapter):
    cap = Capability(
        kind="ssh-files", label="Linux / PEM files over SSH", status="live-verified", bindings=["files"],
        creds=["username", "password", "private_key"],
        limitations=["Files are replaced in place after a .acr-prev backup; rollback restores the backup.",
                     "The reload command runs with sudo -n when settings.sudo is true (passwordless sudo for that command only)."])
    defaults: dict = {}

    def _s(self, k, d=None):
        return self.settings.get(k, self.defaults.get(k, d))

    def _ssh(self):
        return SSH(self.host, self.port or 22, self.creds.get("username"), self.creds.get("password"), self.creds.get("private_key"),
                   host_key_sha256=self._s("host_key_sha256", ""), log=self.log)

    def _sudo(self, cmd):
        return ("sudo -n " + cmd) if self._s("sudo") else cmd

    def _install_flags(self, mode: str) -> str:
        """install(1) flags: mode, and optional settings.file_owner (user or user:group)."""
        flags = f"-m {mode}"
        owner = self._s("file_owner")
        if owner:
            o, _, g = str(owner).partition(":")
            g = g or o
            if not o or any(c in (o + g) for c in " \t\n\"'`$;|&<>()"):
                raise AdapterError("file_owner must be a simple user or user:group name")
            flags += f" -o {o} -g {g}"
        return flags

    def _read_bytes(self, path: str) -> bytes:
        """Read a possibly binary file (PKCS#12 keystore) via sudo base64."""
        with self._ssh() as s:
            rc, out, err = s.run(self._sudo(f"base64 {shlex.quote(path)}"))
        if rc != 0 or not str(out).strip():
            return b""
        try:
            return base64.b64decode("".join(str(out).split()))
        except Exception:
            return b""

    def preflight(self):
        with self._ssh() as s:
            rc, out, _ = s.run("hostname; uname -sr")
        hn, _, ver = out.strip().partition("\n")
        return {"hostname": hn, "version": ver}

    def install(self, bundle):
        # stage next to the destination as <file>.acr-new; bind() moves them into place
        files = self._files(bundle)
        with self._ssh() as s:
            rc_d, stage_dir, err_d = s.run("mktemp -d -t acr-stage.XXXXXX")
            stage_dir = (stage_dir or "").strip()
            if rc_d != 0 or not stage_dir:
                raise AdapterError(f"could not create remote staging dir: {(err_d or '').strip()[:200]}")
            try:
                for path, data, mode in files:
                    tmp = posixpath.join(stage_dir, f"{bundle.name}-{posixpath.basename(path)}")
                    sf = s.sftp()
                    with sf.open(tmp, "wb") as f:
                        f.write(data)
                    sf.chmod(tmp, 0o600)
                    sf.close()
                    rc, out, err = s.run(self._sudo(f"install {self._install_flags(mode)} {shlex.quote(tmp)} {shlex.quote(path + '.acr-new')}") + f" && rm -f {shlex.quote(tmp)}")
                    if rc != 0:
                        raise AdapterError(f"could not stage {path}: {err.strip()[:200]}")
            finally:
                s.run(f"rm -rf {shlex.quote(stage_dir)}")
        self.log(f"ssh-files: staged {len(files)} file(s) for {bundle.name}")

    def _files(self, bundle):
        out = []
        if self._s("cert_path"):
            out.append((self._s("cert_path"), bundle.cert_pem, "644"))
        if self._s("fullchain_path"):
            out.append((self._s("fullchain_path"), bundle.fullchain_pem(), "644"))
        if self._s("chain_path"):
            out.append((self._s("chain_path"), bundle.chain_pem, "644"))
        if self._s("key_path"):
            out.append((self._s("key_path"), bundle.key_pem, "600"))
        if not out:
            raise AdapterError("set settings.cert_path/fullchain_path and key_path")
        return out

    def _read(self, path):
        with self._ssh() as s:
            rc, out, _ = s.run(self._sudo(f"cat {shlex.quote(path)}"))
        return out if rc == 0 else ""

    def installed_ok(self, bundle):
        p = self._s("cert_path") or self._s("fullchain_path")
        staged = self._read(p + ".acr-new") or self._read(p)
        from ..certs import info
        try:
            return info(staged).sha256 == bundle.sha256
        except Exception:
            return False

    def bind(self, name, binding):
        paths = [p for p in (self._s("cert_path"), self._s("fullchain_path"), self._s("chain_path"), self._s("key_path")) if p]
        prev = None
        with self._ssh() as s:
            for p in paths:
                q = shlex.quote(p)
                s.run(self._sudo(f"sh -c 'test -f {q} && cp -p {q} {q}.acr-prev; mv -f {q}.acr-new {q}'"))
            prev = "files.acr-prev"
            self._reload(s)
        return prev

    def rollback(self, prev, binding):
        paths = [p for p in (self._s("cert_path"), self._s("fullchain_path"), self._s("chain_path"), self._s("key_path")) if p]
        with self._ssh() as s:
            for p in paths:
                q = shlex.quote(p)
                s.run(self._sudo(f"sh -c 'test -f {q}.acr-prev && cp -p {q}.acr-prev {q}'"))
            self._reload(s)

    def _reload(self, s):
        cmd = self._s("reload_cmd")
        if cmd:
            rc, out, err = s.run(self._sudo(cmd), timeout=120)
            if rc != 0:
                raise AdapterError(f"reload failed: {err.strip()[:200]}")
            self.log("ssh-files: reload ok")

    def remove(self, name):
        return None  # files are replaced in place; the .acr-prev backup is the rollback copy

    def inventory(self):
        rows = []
        for k in ("cert_path", "fullchain_path"):
            p = self._s(k)
            if p:
                pem = self._read(p)
                if "BEGIN CERTIFICATE" in pem:
                    rows.append(pem_row(p, pem, has_key=True, used_by=["files"]))
                    break
        return rows


class UniFi(SshFiles):
    """Ubiquiti UniFi OS console (UDM/UDR/UCG/Cloud Key Gen2+). SIMULATED: no UniFi hardware in the lab.
    Paths and restart command follow Ubiquiti community docs for UniFi OS 3.x/4.x."""
    cap = Capability(
        kind="unifi", label="Ubiquiti UniFi OS (simulated)", status="simulated", bindings=["files"],
        creds=["username", "password", "private_key"],
        limitations=["Not tested on real UniFi hardware (none available in the lab); verified against a Linux stand-in with the same file layout.",
                     "Ubiquiti has no certificate API. SSH must be enabled on the console (Settings > Control Plane > Console > SSH).",
                     "UniFi OS firmware updates can reset the certificate; ACR re-pushes on its next check when the served fingerprint differs.",
                     "Restarting unifi-core logs out GUI sessions for about 30 seconds."])
    defaults = {"cert_path": "/data/unifi-core/config/unifi-core.crt", "key_path": "/data/unifi-core/config/unifi-core.key",
                "reload_cmd": "systemctl restart unifi-core", "sudo": False}


class Nginx(SshFiles):
    """nginx on Linux: full chain + key PEM files, `nginx -t` before a graceful reload (no dropped connections)."""
    cap = Capability(
        kind="nginx", label="nginx (Linux, SSH)", status="live-verified", bindings=["files"],
        creds=["username", "password", "private_key"],
        limitations=["Point ssl_certificate at settings.fullchain_path and ssl_certificate_key at settings.key_path once; ACR then swaps the files.",
                     "Runs `nginx -t` before reload; a failed test restores the .acr-prev files and reloads again.",
                     "Reload uses sudo -n (grant NOPASSWD for the reload command only)."])
    defaults = {"fullchain_path": "/etc/acr/certs/site.fullchain.pem", "key_path": "/etc/acr/certs/site.key.pem",
                "reload_cmd": "sh -c 'nginx -t -q && systemctl reload nginx'", "sudo": True}


class Apache(SshFiles):
    """Apache httpd on Linux (Debian apache2 or RHEL httpd): `apachectl configtest` before a graceful reload."""
    cap = Capability(
        kind="apache", label="Apache httpd (Linux, SSH)", status="live-verified", bindings=["files"],
        creds=["username", "password", "private_key"],
        limitations=["SSLCertificateFile -> settings.fullchain_path (Apache 2.4.8+ reads the chain from it), SSLCertificateKeyFile -> settings.key_path.",
                     "Default reload is `systemctl reload apache2`; set reload_cmd to `sh -c 'apachectl configtest && systemctl reload httpd'` on RHEL.",
                     "Reload uses sudo -n (grant NOPASSWD for the reload command only)."])
    defaults = {"fullchain_path": "/etc/acr/certs/site.fullchain.pem", "key_path": "/etc/acr/certs/site.key.pem",
                "reload_cmd": "sh -c 'apachectl configtest && systemctl reload apache2'", "sudo": True}

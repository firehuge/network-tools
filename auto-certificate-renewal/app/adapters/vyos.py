"""VyOS 1.4+/rolling over SSH. Uses the PKI tree:
  set pki certificate <name> certificate '<base64 DER>'
  set pki certificate <name> private key '<base64 PKCS#8>'
  set pki ca <name> certificate '<base64 DER>'        (intermediates)
Bind: https -> set service https certificates certificate <name>  (VyOS HTTP API / GUI)
"""
import base64
import shlex

from cryptography.hazmat.primitives import hashes, serialization

from .base import Adapter, AdapterError, Capability
from .sshcli import SSH


class VyOS(Adapter):
    cap = Capability(
        kind="vyos", label="VyOS", status="live-verified", bindings=["https"],
        creds=["username", "password"],
        limitations=[
            "VyOS has an ACME client for its own HTTPS service only (pki certificate <n> acme, HTTP-01). ACR handles any name via DNS-01.",
            "Changes are applied with commit; ACR also runs save so they survive a reboot (settings.save=false to skip).",
            "Binding 'https' turns on the VyOS HTTPS API service if it was off; only bind where that is wanted.",
        ])

    def _ssh(self):
        return SSH(self.host, self.port or 22, self.creds.get("username"), self.creds.get("password"),
                   host_key_sha256=self.settings.get("host_key_sha256", ""), log=self.log)

    def _config(self, cmds: list[str], what: str):
        script = "source /opt/vyatta/etc/functions/script-template\nconfigure\n" + "\n".join(cmds) + "\ncommit\n" + \
                 ("save\n" if self.settings.get("save", True) else "") + "exit\n"
        with self._ssh() as s:
            rc, out, err = s.run("vbash -s", stdin_data=script, timeout=180)
        bad = [l for l in (out + err).splitlines() if any(w in l.lower() for w in ("failed", "error", "invalid", "not valid"))]
        if rc != 0 or bad:
            raise AdapterError(f"VyOS {what} failed: {' | '.join(bad)[:300] or 'exit ' + str(rc)}")

    def _value(self, path: str) -> str:
        with self._ssh() as s:
            rc, out, _ = s.run(f"/bin/cli-shell-api returnActiveValue {path}")
        return out.strip() if rc == 0 else ""

    def preflight(self):
        with self._ssh() as s:
            rc, out, _ = s.run("/opt/vyatta/bin/vyatta-op-cmd-wrapper show version")
        ver = next((l.split(":", 1)[1].strip() for l in out.splitlines() if l.lower().startswith("version")), "")
        hn = self._value("system host-name")
        self.log(f"vyos: {hn} {ver}")
        return {"hostname": hn, "version": ver}

    def install(self, bundle):
        der = lambda c: base64.b64encode(c.public_bytes(serialization.Encoding.DER)).decode()
        key_b64 = bundle.b64_body(bundle.key_pem)
        cmds = [f"set pki certificate {bundle.name} certificate {shlex.quote(der(bundle.cert))}",
                f"set pki certificate {bundle.name} private key {shlex.quote(key_b64)}"]
        for ca in bundle.chain:
            cmds.append(f"set pki ca acr-ca-{ca.fingerprint(hashes.SHA256()).hex()[:12]} certificate {shlex.quote(der(ca))}")
        self._config(cmds, "import")
        self.log(f"vyos: imported {bundle.name}")

    def installed_ok(self, bundle):
        v = self._value(f"pki certificate {bundle.name} certificate")
        if not v:
            return False
        import hashlib
        return hashlib.sha256(base64.b64decode(v)).hexdigest() == bundle.sha256

    def bind(self, name, binding):
        if binding.get("type") != "https":
            return super().bind(name, binding)
        prev = self._value("service https certificates certificate") or None
        self._config([f"set service https certificates certificate {name}"], "bind https")
        self.log(f"vyos: https -> {name} (was {prev})")
        return prev

    def remove(self, name):
        self.guard_name(name)
        self._config([f"delete pki certificate {name}"], "remove")
        self.log(f"vyos: removed {name}")

    def inventory(self):
        import base64 as b64
        from cryptography import x509
        from .base import pem_row
        rows = []
        with self._ssh() as s:
            for tree, ca in (("pki certificate", False), ("pki ca", True)):
                rc, out, _ = s.run(f"/bin/cli-shell-api listActiveNodes {tree}")
                names = [n.strip("'") for n in out.split()] if rc == 0 else []
                for n in names:
                    rc, v, _ = s.run(f"/bin/cli-shell-api returnActiveValue {tree} {n} certificate")
                    if not v.strip():
                        rows.append({"name": n, "ca": ca, "error": "no certificate body (ACME-managed?)"})
                        continue
                    pem = x509.load_der_x509_certificate(b64.b64decode(v.strip())).public_bytes(serialization.Encoding.PEM)
                    rows.append(pem_row(n, pem, ca=ca, has_key=not ca, used_by=[]))
            rc, httpsc, _ = s.run("/bin/cli-shell-api returnActiveValue service https certificates certificate")
        for r in rows:
            if r["name"] == httpsc.strip():
                r["used_by"] = ["https"]
        return rows

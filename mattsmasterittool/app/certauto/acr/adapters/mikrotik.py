"""MikroTik RouterOS 7 over SSH + SFTP.
Install: SFTP upload <name>.crt and <name>.key, `/certificate import` both (key attaches to the cert), delete files.
Check:   `/certificate print detail where name=...` -> fingerprint (SHA-256 hex)
Bind:    www-ssl | api-ssl -> `/ip service set <svc> certificate=<name>`
"""
import re

from cryptography.hazmat.primitives import hashes, serialization

from .base import Adapter, AdapterError, Capability
from .sshcli import SSH


class RouterOS(Adapter):
    cap = Capability(
        kind="mikrotik", label="MikroTik RouterOS", status="live-verified", bindings=["www-ssl", "api-ssl"],
        creds=["username", "password"],
        limitations=[
            "RouterOS 7 has a built-in ACME client (/certificate enable-ssl-certificate) but only HTTP-01 on port 80 and only for itself.",
            "The SSH user needs the 'ssh', 'ftp' (SFTP), 'read', 'write' and 'policy' policies.",
            "Imported names: RouterOS appends _0 to the first certificate in a file; ACR renames it to the exact object name.",
        ])

    def _ssh(self):
        return SSH(self.host, self.port or 22, self.creds.get("username"), self.creds.get("password"),
                   host_key_sha256=self.settings.get("host_key_sha256", ""), log=self.log)

    def _run(self, s, cmd):
        rc, out, err = s.run(cmd, timeout=60)
        low = re.sub(r"decryption-failures:\s*0", "", out.lower())
        if "failure" in low or "bad command" in low or "syntax error" in low:
            raise AdapterError(f"RouterOS: {cmd.split()[0]} failed: {out.strip()[:200]}")
        return out

    def preflight(self):
        with self._ssh() as s:
            out = self._run(s, ":put ([/system identity get name] . \" \" . [/system resource get version])")
        hn, _, ver = out.strip().partition(" ")
        self.log(f"mikrotik: {hn} {ver}")
        return {"hostname": hn, "version": ver}

    def install(self, bundle):
        n = bundle.name
        with self._ssh() as s:
            sf = s.sftp()
            try:
                with sf.open(f"{n}.crt", "wb") as f:
                    f.write(bundle.cert_pem)
                with sf.open(f"{n}.key", "wb") as f:
                    f.write(bundle.key_pem_traditional())
                for i, ca in enumerate(bundle.chain):
                    with sf.open(f"{n}-ca{i}.crt", "wb") as f:
                        f.write(ca.public_bytes(serialization.Encoding.PEM))
            finally:
                sf.close()
            try:
                self._run(s, f'/certificate import file-name={n}.crt name={n} passphrase=""')
                self._run(s, f'/certificate import file-name={n}.key name={n} passphrase=""')
                for i, ca in enumerate(bundle.chain):
                    cn = f"acr-ca-{ca.fingerprint(hashes.SHA256()).hex()[:12]}"
                    have = self._run(s, f':put [:len [/certificate find where name="{cn}"]]').strip()
                    if have == "0":
                        self._run(s, f'/certificate import file-name={n}-ca{i}.crt name={cn} passphrase=""')
            finally:
                s.run(f'/file remove [find where name~"^{n}"]')
        self.log(f"mikrotik: imported {n}")

    def _detail(self, s, name):
        return self._run(s, f'/certificate print detail without-paging where name="{name}"')

    def installed_ok(self, bundle):
        with self._ssh() as s:
            out = self._run(s, f':local i [/certificate find where name="{bundle.name}"]; :if ([:len $i] = 0) do={{:put "none"}} else={{:put ([/certificate get $i fingerprint] . " " . [/certificate get $i private-key])}}').strip()
        fp, _, key = out.partition(" ")
        ok = fp.lower() == bundle.sha256 and key.strip() == "true"
        if not ok:
            self.log(f"mikrotik: read-back fp={'match' if fp.lower() == bundle.sha256 else fp[:16]} private-key={key.strip()}")
        return ok

    def bind(self, name, binding):
        svc = binding.get("type")
        if svc not in ("www-ssl", "api-ssl"):
            return super().bind(name, binding)
        with self._ssh() as s:
            prev = self._run(s, f":put [/ip service get {svc} certificate]").strip() or None
            self._run(s, f"/ip service set {svc} certificate={name}")
        prev = None if prev in ("none", "") else prev
        self.log(f"mikrotik: {svc} -> {name} (was {prev})")
        return prev

    def remove(self, name):
        self.guard_name(name)
        with self._ssh() as s:
            self._run(s, f'/certificate remove [find where name="{name}"]')
        self.log(f"mikrotik: removed {name}")

    def inventory(self):
        rows = []
        with self._ssh() as s:
            out = self._run(s, "/certificate print detail terse without-paging")
            svc = {k: self._run(s, f":put [/ip service get {k} certificate]").strip() for k in ("www-ssl", "api-ssl")}
        for line in out.splitlines():
            if "name=" not in line:
                continue
            kv = dict(re.findall(r'([\w-]+)=("[^"]*"|\S+)', line))
            kv = {k: v.strip('"') for k, v in kv.items()}
            flags = line.split("name=")[0]
            n = kv.get("name", "")
            rows.append({"name": n, "subject": kv.get("common-name", ""), "issuer": kv.get("issuer", ""),
                         "not_after": kv.get("invalid-after", ""), "sha256": kv.get("fingerprint", ""),
                         "has_key": " K" in f" {flags}" or "K" in flags, "ca": "A" in flags or "L" in flags and "T" in flags,
                         "used_by": [k for k, v in svc.items() if v == n],
                         "key": f"{kv.get('key-type', '')} {kv.get('key-size', '')}".strip(), "sig": kv.get("digest-algorithm", "")})
        return rows

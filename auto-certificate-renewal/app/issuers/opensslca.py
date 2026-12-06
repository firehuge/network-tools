"""OpenSSL CA issuer: signs CSRs with an `openssl ca` hierarchy (one section per encryption level).

The CA keys and their passphrase file stay on the CA host. ACR only sends the CSR and gets the certificate back.
mode "local": the CA files are on the ACR host. mode "winrm": the CA is a Windows host reached over WinRM HTTPS with a
pinned listener certificate (same transport as the AD CS issuer). OpenSSL 3.5+ is needed for ML-DSA levels.

settings:
  mode            local | winrm
  openssl         path to openssl(.exe) on the CA host
  config          path to the openssl ca config on the CA host
  section         CA section name template, default "tier-{base}" ({base} = rsa2048, ec384, mldsa65, ...)
  sections        optional {base: section} overrides
  passin          openssl -passin value for the CA key, e.g. "file:C:/LabTiers/private/.pass" (read on the CA host only)
  chain           comma list of chain files on the CA host (issuing first), default
                  "<config dir>/{base}/issuing.pem,<config dir>/{base}/root.pem"
  extensions      {"rsa": "v3_tls_rsa", "default": "v3_tls", "ike_rsa": "v3_ike_rsa", "ike": "v3_ike"}
  days            optional leaf lifetime (else the section's default_days)
  modules         optional OPENSSL_MODULES directory (Windows builds)
  host/port/winrm_cert_sha256  for mode winrm; secret {"username", "password"}
profile (per certificate): comma tokens; "ike" picks the IKE extensions; a level id (e.g. rsa4096-sha512) sets the digest.
"""
import base64
import os
import posixpath
import re
import subprocess
import tempfile
import uuid

from cryptography import x509

from .. import levels
from ..certs import key_level, split_pem_chain
from .base import Issued, Issuer, IssuerError

_EXT = {"rsa": "v3_tls_rsa", "default": "v3_tls", "ike_rsa": "v3_ike_rsa", "ike": "v3_ike"}
_SAFE = re.compile(r"^[A-Za-z0-9_.:/\\ -]+$")


class OpenSslCaIssuer(Issuer):
    kind = "opensslca"

    def _plan(self, csr_pem: bytes, profile: str):
        st = self.settings
        csr = x509.load_pem_x509_csr(csr_pem)
        if not csr.is_signature_valid:
            raise IssuerError("CSR signature does not verify")
        base = key_level(csr.public_key())
        toks = [t.strip() for t in (profile or "").split(",") if t.strip()]
        lvl = next((t for t in toks if t in levels.LEVELS), None)
        md = levels.get(lvl).hash if lvl else levels.get(base).hash if base in levels.LEVELS else ""
        if lvl and key_level(csr.public_key()) != levels.get(lvl).family + str(levels.get(lvl).size):
            raise IssuerError(f"profile level {lvl} does not match the CSR key ({base})")
        section = (st.get("sections") or {}).get(base) or st.get("section", "tier-{base}").format(base=base)
        ext = {**_EXT, **(st.get("extensions") or {})}
        kind = ("ike_" if "ike" in toks else "") + ("rsa" if base.startswith("rsa") else "default")
        extension = ext.get(kind) or ext["ike" if "ike" in toks else "default"]
        cfg_dir = posixpath.dirname(st["config"].replace("\\", "/"))
        chain = [c.strip().format(base=base) for c in st.get("chain", f"{cfg_dir}/{{base}}/issuing.pem,{cfg_dir}/{{base}}/root.pem").split(",")]
        for v in [section, extension, md, st["config"], st["openssl"], st.get("passin", ""), *chain]:
            if v and not _SAFE.match(v):
                raise IssuerError(f"unsafe characters in opensslca setting value {v!r}")
        args = ["ca", "-batch", "-config", st["config"], "-name", section, "-extensions", extension, "-notext"]
        if md:
            args += ["-md", md]
        if st.get("days"):
            args += ["-days", str(int(st["days"]))]
        if st.get("passin"):
            args += ["-passin", st["passin"]]
        return base, section, args, chain

    def issue(self, csr_pem, names, profile="", log=print) -> Issued:
        base, section, args, chain = self._plan(csr_pem, profile)
        if self.settings.get("mode", "local") == "winrm":
            cert, chain_pem = self._issue_winrm(csr_pem, args, chain)
        else:
            cert, chain_pem = self._issue_local(csr_pem, args, chain)
        leaf = split_pem_chain(cert)
        if not leaf:
            raise IssuerError("openssl ca returned no certificate")
        log(f"opensslca: {section} issued {names[0]} ({base})")
        return Issued(leaf[0], chain_pem, [f"OpenSSL CA section {section}"])

    def _env(self):
        e = dict(os.environ)
        if self.settings.get("modules"):
            e["OPENSSL_MODULES"] = self.settings["modules"]
        return e

    def _issue_local(self, csr_pem, args, chain):
        with tempfile.TemporaryDirectory(prefix="acr-ossl-") as d:
            ci, co = os.path.join(d, "req.csr"), os.path.join(d, "out.pem")
            open(ci, "wb").write(csr_pem)
            r = subprocess.run([self.settings["openssl"], *args, "-in", ci, "-out", co], capture_output=True, text=True,
                               timeout=120, env=self._env())
            if r.returncode != 0 or not os.path.exists(co):
                raise IssuerError("openssl ca failed: " + _tail(r.stderr or r.stdout))
            cert = open(co, "rb").read()
        return cert, b"".join(open(p, "rb").read().strip() + b"\n" for p in chain)

    def _session(self):
        from ..winrmx import pinned_session
        st = self.settings
        return pinned_session(st["host"], int(st.get("port", 5986)), st.get("winrm_cert_sha256", ""),
                              self.secret.get("username", ""), self.secret.get("password", ""))

    def _issue_winrm(self, csr_pem, args, chain):
        from ..winrmx import WinRMError, ps_quote, put_file, run
        q = " ".join(ps_quote(a) for a in args)
        mods = f"$env:OPENSSL_MODULES={ps_quote(self.settings['modules'])}\n" if self.settings.get("modules") else ""
        tag = uuid.uuid4().hex
        d = f"(Join-Path $env:TEMP 'acr-{tag}')"
        # openssl writes progress to stderr; with ErrorActionPreference=Stop PowerShell 5.1 turns that into a
        # terminating error, so the native call runs with Continue and success is judged by the output file.
        script = mods + f"""$d = {d}
try {{
  $ErrorActionPreference = 'Continue'
  $o = & {ps_quote(self.settings['openssl'])} {q} -in "$d\\req.csr" -out "$d\\out.pem" 2>&1 | Out-String
  $ErrorActionPreference = 'Stop'
  if (-not (Test-Path "$d\\out.pem")) {{ 'ACR-ERR ' + $o; exit 0 }}
  'CERT ' + [Convert]::ToBase64String([IO.File]::ReadAllBytes("$d\\out.pem"))
  foreach ($c in @({", ".join(ps_quote(c) for c in chain)})) {{ 'CHAIN ' + [Convert]::ToBase64String([IO.File]::ReadAllBytes($c)) }}
}} finally {{ Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue }}"""
        try:
            s = self._session()
            run(s, f"New-Item -ItemType Directory {d} | Out-Null", "openssl ca (temp dir)")
            try:
                put_file(s, f"(Join-Path {d} 'req.csr')", csr_pem, "openssl ca (CSR upload)")
            except WinRMError:
                run(s, f"Remove-Item {d} -Recurse -Force -ErrorAction SilentlyContinue", "cleanup")
                raise
            out = run(s, script, "openssl ca")
        except WinRMError as e:
            raise IssuerError(str(e)) from e
        if "ACR-ERR" in out:
            raise IssuerError("openssl ca failed on the CA host: " + _tail(out.split("ACR-ERR", 1)[1]))
        cert = b"".join(base64.b64decode(l[5:]) for l in out.splitlines() if l.startswith("CERT "))
        chain_pem = b"".join(base64.b64decode(l[6:]).strip() + b"\n" for l in out.splitlines() if l.startswith("CHAIN "))
        return cert, chain_pem

    def check(self):
        st = self.settings
        if st.get("mode", "local") == "winrm":
            from ..winrmx import ps_quote, run
            out = run(self._session(), f"& {ps_quote(st['openssl'])} version; Test-Path {ps_quote(st['config'])}", "openssl version")
        else:
            r = subprocess.run([st["openssl"], "version"], capture_output=True, text=True, timeout=30, env=self._env())
            out = r.stdout + ("\nTrue" if os.path.exists(st["config"]) else "\nFalse")
        ok = "OpenSSL" in out and out.strip().endswith("True")
        m = re.search(r"OpenSSL (\d+)\.(\d+)", out)
        pqc = bool(m and (int(m.group(1)), int(m.group(2))) >= (3, 5))
        return {"ok": ok, "detail": out.strip()[-160:], "ml_dsa_capable": pqc}


def _tail(s: str, n: int = 400) -> str:
    s = re.sub(r"\s+", " ", s or "").strip()
    return s[-n:]

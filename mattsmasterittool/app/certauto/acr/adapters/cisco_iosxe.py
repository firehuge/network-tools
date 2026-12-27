import hashlib
"""Cisco IOS XE (Catalyst 8000V, ISR/ASR, Catalyst 9k) over SSH.

Install: `crypto pki import <tp> pkcs12 terminal password <p>` then paste base64 PKCS#12 (modern first, legacy fallback).
         IOS XE creates the trustpoint and a key pair named <tp>.
Bind:    https-server -> `ip http secure-trustpoint <tp>` (web UI / RESTCONF)
         (IKEv2 profiles use `pki trustpoint <tp>` under the profile; planned, tested last)
Commit:  `write memory` when settings.save is true (default).
Remove:  `no crypto pki trustpoint <tp>` (also removes the certificate) and `crypto key zeroize ... <tp>`.
"""
import base64
import re

from cryptography.hazmat.primitives import hashes, serialization

from ..certs import new_passphrase
from .base import Adapter, AdapterError, Capability
from .sshcli import SSH

PROMPT = ("#",)


class IosXE(Adapter):
    cap = Capability(
        kind="cisco-iosxe", label="Cisco IOS XE", status="live-verified", bindings=["https-server", "ikev2-profile"],
        creds=["username", "password", "enable_password"],
        limitations=["IOS XE 17.18 rejects ECDSA keys in PKCS#12 import (PKI-3-PKCS12_IMPORT_FAILURE); use key rsa3072 for this device (verified live).",
            "ACR imports a PKCS#12 bundle with `crypto pki import <tp> pkcs12 terminal` over SSH (PBES2/AES-256; legacy 3DES only if the device refuses it, logged as a crypto exception).", "The bundle carries only the issuing CA certificate (a full LE chain overflows the terminal paste buffer).",
            "Trustpoint names: ACR uses acr-<label>-<YYYYMMDD>-v<n>; IOS XE also names the key pair after the trustpoint.",
            "RESTCONF has no write model for PKI import in IOS XE 17.x, so SSH CLI is used.",
        ])

    def _open(self):
        s = SSH(self.host, self.port or 22, self.creds.get("username"), self.creds.get("password"),
                host_key_sha256=self.settings.get("host_key_sha256", ""), log=self.log)
        sh = s.shell()
        out = sh.read_until([">", "#"], 20)
        if out.rstrip().endswith(">"):
            sh.send("enable\n", "assword", 10)
            sh.send((self.creds.get("enable_password") or self.creds.get("password", "")) + "\n", "#", 10)
        sh.send("terminal length 0\n", "#", 10)
        return s, sh

    def _exec(self, cmd, timeout=60) -> str:
        s, sh = self._open()
        try:
            return sh.send(cmd + "\n", "#", timeout)
        finally:
            s.close()

    def preflight(self):
        out = self._exec("show version | include Cisco IOS XE Software|uptime is|cisco C")
        hn = re.search(r"^(\S+) uptime is", out, re.M)
        ver = re.search(r"Version ([\w.()]+)", out)
        r = {"hostname": hn.group(1) if hn else "", "version": ver.group(1) if ver else ""}
        self.log(f"iosxe: {r['hostname']} {r['version']}")
        return r

    def _pkcs12_terminal(self, name, blob: bytes, pw: str) -> str:
        b64 = base64.b64encode(blob).decode()
        s, sh = self._open()
        try:
            sh.send("configure terminal\n", "(config)#", 10)
            out = sh.send(f"crypto pki import {name} pkcs12 terminal password {pw}\n", ["quit", "base 64", "%", "(config)#"], 20)
            import time as _t
            for n, i in enumerate(range(0, len(b64), 64)):
                sh.send(b64[i:i + 64] + "\n")
                if n % 8 == 7:
                    _t.sleep(0.15)  # IOS XE drops pasted input if it arrives too fast
            out += sh.send("quit\n", ["uccess", "ailed", "rror", "Invalid"], 45)
            out += sh.drain(2)
            sh.send("end\n", "#", 10)
        finally:
            s.close()
        return "\n".join(l.strip() for l in out.splitlines() if l.strip() and pw not in l and not re.fullmatch(r"[A-Za-z0-9+/=]{20,}", l.strip()))

    def install(self, bundle):
        """crypto pki import <tp> pkcs12 terminal: modern PKCS#12 (PBES2/AES-256) first; if IOS XE rejects it and
        settings.allow_legacy_pkcs12 is true, retry 3DES/SHA-1 PKCS#12 and log the exception (SP 800-131A)."""
        from ..certs import Bundle, split_pem_chain
        ch = split_pem_chain(bundle.chain_pem)
        bundle = Bundle(bundle.name, bundle.cert_pem, ch[0] if ch else b"", bundle.key_pem)  # trustpoint needs only the issuing CA
        pw = new_passphrase()
        out = self._pkcs12_terminal(bundle.name, bundle.pkcs12(pw), pw)
        if not self.installed_ok(bundle):
            if not self.settings.get("allow_legacy_pkcs12", True):
                raise AdapterError("IOS XE rejected modern PKCS#12: " + " | ".join(out.splitlines()[-6:])[:500])
            self.log("iosxe: modern PKCS#12 not accepted (" + " | ".join(out.splitlines()[-3:])[:200] + "); CRYPTO EXCEPTION: retrying with legacy 3DES/SHA-1 PKCS#12 (transport wrapper only, inside SSH)")
            self._exec(f"configure terminal\nno crypto pki trustpoint {bundle.name}\nyes\nend")
            pw = new_passphrase()
            out = self._pkcs12_terminal(bundle.name, bundle.pkcs12(pw, legacy=True), pw)
            if not self.installed_ok(bundle):
                raise AdapterError("IOS XE import failed: " + " | ".join(out.splitlines()[-8:])[:700])
        self.log(f"iosxe: imported trustpoint {bundle.name}")

    def _tp_cert_fps(self, name) -> list[str]:
        out = self._exec(f"show crypto pki certificates verbose {name}")
        return [f.replace(" ", "").lower() for f in re.findall(r"Fingerprint SHA1:\s*([0-9A-Fa-f ]+)", out)]

    def installed_ok(self, bundle):
        sha1 = hashlib.sha1(bundle.cert.public_bytes(serialization.Encoding.DER), usedforsecurity=False).hexdigest()
        return sha1 in self._tp_cert_fps(bundle.name)

    def bind(self, name, binding):
        btype = binding.get("type")
        if btype == "ikev2-profile":
            target = (binding.get("target") or "").strip()
            if not target or not re.fullmatch(r"[A-Za-z0-9._-]+", target):
                raise AdapterError("ikev2-profile binding requires a valid profile name in binding.target")
            cur = self._exec(f"show running-config | section ^crypto ikev2 profile {target}$")
            m = re.search(r"^\s+pki trustpoint (\S+)", cur, re.M)
            prev = m.group(1) if m else None
            s, sh = self._open()
            try:
                sh.send("configure terminal\n", "(config)#", 10)
                sh.send(f"crypto ikev2 profile {target}\n", ["(config-ikev2-profile)#", "(config)#"], 15)
                o = sh.send(f"pki trustpoint {name}\n", ["(config-ikev2-profile)#", "(config)#"], 20)
                sh.send("end\n", "#", 10)
            finally:
                s.close()
            if "%" in o and ("Invalid" in o or "Error" in o):
                raise AdapterError(f"IOS XE refused ikev2-profile pki trustpoint: {o[:200]}")
            self.log(f"iosxe: crypto ikev2 profile {target} -> pki trustpoint {name} (was {prev})")
            return prev
        if btype != "https-server":
            return super().bind(name, binding)
        cur = self._exec("show running-config | include ^ip http secure-trustpoint")
        m = re.search(r"ip http secure-trustpoint (\S+)", cur)
        prev = m.group(1) if m else None
        s, sh = self._open()
        try:
            sh.send("configure terminal\n", "(config)#", 10)
            o = sh.send(f"ip http secure-trustpoint {name}\n", "(config)#", 20)
            sh.send("end\n", "#", 10)
        finally:
            s.close()
        if "%" in o and "Invalid" in o:
            raise AdapterError(f"IOS XE refused secure-trustpoint: {o[:200]}")
        self.log(f"iosxe: ip http secure-trustpoint {name} (was {prev})")
        return prev

    def commit(self, note=""):
        if self.settings.get("save", True):
            self._exec("write memory", 120)
            self.log("iosxe: write memory")

    def remove(self, name):
        self.guard_name(name)
        s, sh = self._open()
        try:
            sh.send("configure terminal\n", "(config)#", 10)
            o = sh.send(f"no crypto pki trustpoint {name}\n", ["[yes/no]", "(config)#"], 20)
            if "[yes/no]" in o:
                sh.send("yes\n", "(config)#", 20)
            o = sh.send(f"crypto key zeroize rsa {name}\n", ["[yes/no]", "(config)#"], 20)
            if "[yes/no]" in o:
                sh.send("yes\n", "(config)#", 20)
            o = sh.send(f"crypto key zeroize ec {name}\n", ["[yes/no]", "(config)#"], 20)
            if "[yes/no]" in o:
                sh.send("yes\n", "(config)#", 20)
            sh.send("end\n", "#", 10)
        finally:
            s.close()
        self.log(f"iosxe: removed trustpoint {name}")

    def inventory(self):
        out = self._exec("show crypto pki certificates", 60)
        rows = []
        for block in re.split(r"\n(?=(?:CA )?Certificate\r?\n)", out):
            if "Certificate" not in block[:20]:
                continue
            subj = re.search(r"Subject:\s*\n(?:\s+.*\n)*?\s+(?:cn|Name)\s*=\s*(.+)", block)
            iss = re.search(r"Issuer:\s*\n(?:\s+.*\n)*?\s+cn\s*=\s*(.+)", block)
            end = re.search(r"end\s+date:\s*(.+)", block)
            tps = re.search(r"Associated Trustpoints:\s*(.+)", block)
            serial = re.search(r"Certificate Serial Number \(hex\):\s*(\S+)", block)
            rows.append({"name": (tps.group(1).strip() if tps else "?"), "subject": subj.group(1).strip() if subj else "",
                         "issuer": iss.group(1).strip() if iss else "", "not_after": end.group(1).strip() if end else "",
                         "serial": serial.group(1).lower() if serial else "", "ca": block.lstrip().startswith("CA "),
                         "has_key": not block.lstrip().startswith("CA "), "used_by": []})
        try:
            cur = self._exec("show running-config | include ^ip http secure-trustpoint")
            m = re.search(r"secure-trustpoint (\S+)", cur)
            for r in rows:
                if m and m.group(1) in r["name"].split() and not r["ca"]:
                    r["used_by"] = ["https-server"]
        except Exception:
            pass
        return rows

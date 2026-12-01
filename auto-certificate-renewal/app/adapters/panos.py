"""Palo Alto Networks PAN-OS (firewall direct) and Panorama (template + push) over the XML API.

Install: type=import&category=keypair&format=pkcs12 (leaf + key), intermediates as category=certificate.
On Panorama, target-tpl=<template> imports into a template; the push sends it to the firewalls.
Bind:    ssl-tls-service-profile -> <certificate>. The profile is what Management (Device > Setup >
         Management > SSL/TLS Service Profile), GlobalProtect portal/gateway and Captive Portal refer to,
         so ACR rotates the certificate *inside* a profile and never edits those references itself.
Commit:  partial commit for the automation admin only (other admins' pending changes are never committed);
         on Panorama, then a template (or template-stack) push to the listed firewall serials.
"""
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

import httpx

from ..cryptopolicy import client_context
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from ..certs import new_passphrase
from .base import Adapter, AdapterError, Capability


PASSIVE_STATES = {"passive", "suspended", "non-functional", "secondary-passive", "secondary-suspended", "secondary-non-functional", "tentative"}


class PanOS(Adapter):
    cap = Capability(
        kind="panos", label="Palo Alto PAN-OS / Panorama", status="live-verified",
        bindings=["ssl-tls-profile", "management", "cert-references"],
        creds=["api_key", "username", "password"],
        limitations=[
            "Certificate object names: 63 characters max on PAN-OS; ACR uses acr-<label>-<YYYYMMDD>-v<n> (31).",
            "Imported certificates and profile changes live in the candidate config: nothing is active until a commit (and on Panorama, a push).",
            "ACR commits only its own admin's changes (partial commit). Give ACR its own admin and API key.",
            "The admin role needs XML API: import, config, commit, op (and on Panorama: commit-all for pushes). Web UI is not needed.",
            "Binding 'ssl-tls-profile' rotates the certificate inside an existing profile (GlobalProtect / Captive Portal keep their references).",
            "Binding 'management' also points the management web UI/API at the profile (Device > Setup > Management > SSL/TLS Service Profile, or Panorama > Setup > Management). Rollback restores the previous profile reference, or the default certificate if there was none.",
            "Binding 'cert-references' finds every SSL/TLS service profile that uses the old certificate (binding.match_cert, then the object ACR last deployed) and moves all of them to the new one; profiles using other certificates are not touched. Management, GlobalProtect and Captive Portal follow their profiles.",
            "Modes: firewall (default), panorama (template + push, also for firewall management via template), panorama-local (Panorama's own certificate store and management).",
            "Panorama: the imported certificate lands in the template's Shared location; firewalls get it on the next template push.",
            "FIPS-CC mode (detected from show system info operational-mode, or settings.fips_cc): ACR checks RSA >= 2048 / ECDSA >= 256 and SHA-256+ signatures before any change, imports the CA chain root first, then the leaf as PEM with a PKCS#8 key encrypted with PBES2/AES-256. A root missing from the issued chain (ACME) can be given with settings.extra_ca_pem (ACR refuses before any change when it is missing). settings.import_format pem|pkcs12 overrides the leaf format; PAN-OS 11.1 FIPS-CC rejects pkcs12 outright.",
        ])

    # --- XML API plumbing -----------------------------------------------------------------------
    def _client(self):
        if not hasattr(self, "_c"):
            self._c = httpx.Client(base_url=f"https://{self.host}:{self.port or 443}", verify=client_context(self.verify_tls), timeout=120)
        return self._c

    def _key(self):
        if self.creds.get("api_key"):
            return self.creds["api_key"]
        if not hasattr(self, "_k"):
            r = self._client().post("/api/", data={"type": "keygen", "user": self.creds.get("username", ""), "password": self.creds.get("password", "")})
            root = ET.fromstring(r.text)
            k = root.findtext(".//key")
            if not k:
                raise AdapterError("PAN-OS keygen failed (check username/password)")
            self._k = k
        return self._k

    def _api(self, params=None, files=None, check=True) -> ET.Element:
        params = dict(params or {})
        headers = {"X-PAN-KEY": self._key()}
        r = self._client().post("/api/", data=params if not files else None, params=params if files else None,
                                files=files, headers=headers)
        if r.status_code in (401, 403):
            raise AdapterError(f"PAN-OS refused the API call ({r.status_code}): check the admin role")
        try:
            root = ET.fromstring(r.text)
        except ET.ParseError as e:
            raise AdapterError(f"PAN-OS returned non-XML (HTTP {r.status_code})") from e
        if check and root.get("status") != "success":
            msg = " ".join(t.strip() for t in root.itertext() if t.strip())[:400]
            raise AdapterError(f"PAN-OS: {msg}")
        return root

    def _op(self, cmd):
        return self._api({"type": "op", "cmd": cmd})

    @property
    def panorama(self):
        return self.settings.get("mode") == "panorama"

    @property
    def mgmt_xpath(self):
        sysxp = "/config/devices/entry[@name='localhost.localdomain']/deviceconfig/system/ssl-tls-service-profile"
        if self.panorama:
            return f"/config/devices/entry[@name='localhost.localdomain']/template/entry[@name={quoteattr(self.settings['template'])}]/config" + sysxp[len("/config"):]
        return sysxp

    @property
    def base(self):
        if self.settings.get("mode") == "panorama-local":
            return "/config/panorama"
        if self.panorama:
            t = self.settings.get("template")
            if not t:
                raise AdapterError("Panorama mode needs settings.template")
            return f"/config/devices/entry[@name='localhost.localdomain']/template/entry[@name={quoteattr(t)}]/config/shared"
        vsys = self.settings.get("vsys")
        return f"/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='{vsys}']" if vsys else "/config/shared"

    # --- contract -------------------------------------------------------------------------------
    def preflight(self):
        root = self._op("<show><system><info></info></system></show>")
        g = lambda t: root.findtext(f".//system/{t}") or ""
        out = {"hostname": g("hostname"), "model": g("model"), "serial": g("serial"), "version": g("sw-version")}
        self.log(f"panos: {out['hostname']} {out['model']} {out['version']}")
        ha = self.ha_state()
        out["ha"] = ha
        out["fips_cc"] = self._fips_cc()
        if out["fips_cc"]:
            self.log("panos: FIPS-CC mode: CA chain is imported before the leaf; leaf key goes as encrypted PKCS#8 PEM")
        if ha["enabled"]:
            self.log(f"panos: HA {ha['mode']} local={ha['local']} peer={ha['peer']} running-sync={ha['running_sync']}")
            if ha["local"] in PASSIVE_STATES and not self.settings.get("allow_passive"):
                raise AdapterError(f"this {'Panorama' if self.panorama else 'firewall'} is the HA {ha['local']} member; deploy to the active peer "
                                   "(config made on a passive member is overwritten by the next sync)")
        return out

    # --- HA awareness ---------------------------------------------------------------------------------
    def ha_state(self) -> dict:
        try:
            r = self._op("<show><high-availability><state></state></high-availability></show>")
        except AdapterError:
            return {"enabled": False}
        en = (r.findtext(".//result/enabled") or "no").lower() == "yes"
        if not en:
            return {"enabled": False}
        f = lambda *xs: next((r.findtext(x) for x in xs if r.findtext(x)), "") or ""
        return {"enabled": True, "mode": f(".//group/mode", ".//local-info/mode"),
                "local": f(".//local-info/state").lower(), "peer": f(".//peer-info/state").lower(),
                "peer_serial": f(".//peer-info/serial-num", ".//peer-info/serial"),
                "running_sync": f(".//group/running-sync", ".//running-sync").lower(),
                "sync_enabled": f(".//group/running-sync-enabled", ".//running-sync-enabled").lower() in ("yes", "")}

    def ha_sync(self, timeout=180):
        """After a commit on the active member: wait for HA config sync, push it if it did not happen."""
        ha = self.ha_state()
        if not ha.get("enabled") or not ha.get("sync_enabled"):
            return ha
        deadline, pushed = time.time() + timeout, False
        while time.time() < deadline:
            ha = self.ha_state()
            if ha.get("running_sync") == "synchronized":
                self.log("panos: HA peer running config synchronized")
                return ha
            if not pushed and time.time() > deadline - timeout + 30:
                self.log("panos: HA peer not synchronized after 30 s; requesting sync-to-remote running-config")
                self._op("<request><high-availability><sync-to-remote><running-config></running-config></sync-to-remote></high-availability></request>")
                pushed = True
            time.sleep(5)
        raise AdapterError(f"HA peer did not synchronize within {timeout}s (running-sync: {ha.get('running_sync')})")

    def ha_push_serials(self, serials: list[str]) -> list[str]:
        """Panorama template push: include each target firewall's HA peer, so both members get the certificate."""
        if not self.settings.get("ha_include_peers", True):
            return serials
        try:
            r = self._op("<show><devices><all></all></devices></show>")
        except AdapterError:
            return serials
        out = list(serials)
        for e in r.iter("entry"):
            sn = e.findtext("serial") or e.get("name")
            peer = e.findtext("ha/peer/serial") or ""
            if sn in serials and peer and peer not in out:
                self.log(f"panos: {sn} is in an HA pair; also pushing to peer {peer}")
                out.append(peer)
        return out

    def _cert_entry(self, name):
        root = self._api({"type": "config", "action": "get", "xpath": f"{self.base}/certificate/entry[@name={quoteattr(name)}]"})
        return root.find(".//entry")

    # --- FIPS-CC ---------------------------------------------------------------------------------------
    def _fips_cc(self) -> bool:
        """settings.fips_cc true/false overrides; otherwise `show system info` operational-mode == fips-cc."""
        ov = self.settings.get("fips_cc")
        if isinstance(ov, bool):
            return ov
        if isinstance(ov, str) and ov.lower() in ("true", "false", "yes", "no"):
            return ov.lower() in ("true", "yes")
        if not hasattr(self, "_fips"):
            try:
                root = self._op("<show><system><info></info></system></show>")
                self._fips = (root.findtext(".//system/operational-mode") or "").strip().lower() in ("fips-cc", "fips", "cc")
            except AdapterError:
                self._fips = False
        return self._fips

    def _trust_anchors(self, bundle):
        """CA certificates from the issued chain (+ settings.extra_ca_pem), root first, de-duplicated."""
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

    @staticmethod
    def fips_problems(bundle) -> list[str]:
        """What PAN-OS FIPS-CC would refuse: key RSA < 2048 / ECDSA < 256, or a signature digest weaker than SHA-256
        on the leaf or any CA certificate. Checked before anything is changed on the device."""
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        bad = []
        k = bundle.cert.public_key()
        if isinstance(k, rsa.RSAPublicKey):
            if k.key_size < 2048:
                bad.append(f"RSA key {k.key_size} bits (FIPS-CC needs 2048 or more)")
        elif isinstance(k, ec.EllipticCurvePublicKey):
            if k.curve.key_size < 256:
                bad.append(f"ECDSA key {k.curve.key_size} bits (FIPS-CC needs 256 or more)")
        else:
            bad.append(f"key type {type(k).__name__} (FIPS-CC accepts RSA or ECDSA)")
        for c in [bundle.cert, *bundle.chain]:
            h = c.signature_hash_algorithm
            if h is None or h.name not in ("sha256", "sha384", "sha512"):
                cn = c.subject.rfc4514_string()
                bad.append(f"{cn} signed with {h.name if h else 'no digest'} (FIPS-CC needs SHA-256 or stronger)")
        return bad

    def _missing_root(self, top) -> str:
        """'' when the top of the chain is self-signed or its issuer is already a CA on the device; else the issuer CN."""
        if top.issuer == top.subject:
            return ""
        from cryptography.x509.oid import NameOID
        cn = lambda n: (n.get_attributes_for_oid(NameOID.COMMON_NAME) or [None])[0]  # noqa: E731
        want = cn(top.issuer)
        want = want.value if want is not None else top.issuer.rfc4514_string()
        try:
            r = self._api({"type": "config", "action": "get", "xpath": f"{self.base}/certificate"}, check=False)
        except AdapterError:
            return ""   # cannot tell; let the device decide
        for e in r.iter("entry"):
            if (e.findtext("common-name") or "").strip() == want and (e.findtext("ca") or "") == "yes":
                return ""
        return want

    def _import_ca(self, ca):
        from cryptography.hazmat.primitives import serialization
        ca_name = f"acr-ca-{ca.fingerprint(hashes.SHA256()).hex()[:12]}"
        if self._cert_entry(ca_name) is not None:
            return False
        p = {"type": "import", "category": "certificate", "certificate-name": ca_name, "format": "pem"}
        if self.panorama:
            p["target-tpl"] = self.settings["template"]
        self._api(p, files={"file": (f"{ca_name}.pem", ca.public_bytes(serialization.Encoding.PEM), "application/x-pem-file")})
        self.log(f"panos: imported CA {ca_name} ({ca.subject.rfc4514_string()})")
        return True

    def install(self, bundle):
        fips = self._fips_cc()
        fmt = (self.settings.get("import_format") or "auto").lower()
        pem_import = fmt == "pem" or (fmt == "auto" and fips)
        if fips:
            bad = self.fips_problems(bundle)
            if bad:
                raise AdapterError("PAN-OS is in FIPS-CC mode and would refuse this certificate: " + "; ".join(bad))
            self.log("panos: FIPS-CC mode: CA chain first (root first), then the leaf with an encrypted PKCS#8 key")
            anchors = self._trust_anchors(bundle)
            missing = self._missing_root(anchors[0] if anchors else bundle.cert)
            if missing:
                raise AdapterError(f"PAN-OS is in FIPS-CC mode and validates the whole chain on import, but the root '{missing}' is "
                                   "neither in the issued chain nor on the device (ACME chains usually end in a cross-signed "
                                   "certificate). Add that self-signed root with the extra_ca_pem device setting; nothing was changed")
            for ca in anchors:
                self._import_ca(ca)
        pw = new_passphrase()
        params = {"type": "import", "category": "keypair", "certificate-name": bundle.name, "passphrase": pw}
        if self.panorama:
            params["target-tpl"] = self.settings["template"]
        if pem_import:
            # leaf PEM + PKCS#8 PEM encrypted with PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC) in one file
            body = bundle.cert_pem.strip() + b"\n" + bundle.key_pem_encrypted(pw)
            params["format"] = "pem"
            files = {"file": (f"{bundle.name}.pem", body, "application/x-pem-file")}
        else:
            params["format"] = "pkcs12"
            files = {"file": (f"{bundle.name}.p12", bundle.pkcs12(pw), "application/octet-stream")}
        try:
            self._api(params, files=files)
        except AdapterError as e:
            msg = str(e).lower()
            if fips and "pkcs12" in msg:
                raise AdapterError(f"{e} (FIPS-CC mode has no PKCS#12 import: remove the import_format setting so ACR sends "
                                   "PEM with an encrypted PKCS#8 key)") from e
            if fips and ("chain" in msg or "ca" in msg.split()):
                raise AdapterError(f"{e} (FIPS-CC mode: the issuing root and all intermediates must be importable first; "
                                   "supply a root missing from the issued chain with the extra_ca_pem device setting)") from e
            raise
        self.log(f"panos: imported keypair {bundle.name} ({params['format']})")
        if not fips:
            for ca in self._trust_anchors(bundle) if self.settings.get("extra_ca_pem") else bundle.chain:
                self._import_ca(ca)

    # --- device-side key generation -------------------------------------------------------------------
    def device_csr(self, name, cn, names, key_type) -> bytes:
        """`request certificate generate ... signed-by external`: PAN-OS makes the key and a CSR; the key stays
        on the firewall/Panorama. Not for Panorama templates (template certs are imported, not generated)."""
        if self.panorama:
            raise AdapterError("device-side keys are not supported for Panorama template pushes; use panorama-local or the firewall")
        if key_type.startswith("rsa"):
            alg = f"<RSA><rsa-nbits>{int(key_type[3:])}</rsa-nbits></RSA>"
        elif key_type in ("ec256", "ec384"):
            alg = f"<ECDSA><ecdsa-nbits>{key_type[2:]}</ecdsa-nbits></ECDSA>"
        else:
            raise AdapterError(f"key type {key_type} cannot be generated on PAN-OS")
        digest = "sha384" if key_type in ("ec384", "rsa3072", "rsa4096") else "sha256"
        hosts = "".join(f"<member>{escape(n)}</member>" for n in names)
        self._op(f"<request><certificate><generate><certificate-name>{escape(name)}</certificate-name><name>{escape(cn)}</name>"
                 f"<algorithm>{alg}</algorithm><digest>{digest}</digest><signed-by>external</signed-by>"
                 f"<hostname>{hosts}</hostname></generate></certificate></request>")
        e = self._cert_entry(name)
        csr = (e.findtext("csr") if e is not None else "") or ""
        if "BEGIN CERTIFICATE REQUEST" not in csr:
            raise AdapterError(f"PAN-OS generated {name} but returned no CSR")
        self.log(f"panos: generated key + CSR {name} on the device ({key_type})")
        return csr.strip().encode() + b"\n"

    def install_signed(self, bundle):
        """Import the CA-signed certificate onto the key PAN-OS generated (same certificate-name), then the chain."""
        params = {"type": "import", "category": "certificate", "certificate-name": bundle.name, "format": "pem"}
        self._api(params, files={"file": (f"{bundle.name}.pem", bundle.cert_pem, "application/x-pem-file")})
        self.log(f"panos: imported signed certificate onto device key {bundle.name}")
        for ca in bundle.chain:
            ca_name = f"acr-ca-{ca.fingerprint(hashes.SHA256()).hex()[:12]}"
            if self._cert_entry(ca_name) is None:
                from cryptography.hazmat.primitives import serialization
                self._api({"type": "import", "category": "certificate", "certificate-name": ca_name, "format": "pem"},
                          files={"file": (f"{ca_name}.pem", ca.public_bytes(serialization.Encoding.PEM), "application/x-pem-file")})
                self.log(f"panos: imported intermediate {ca_name}")

    def installed_ok(self, bundle):
        e = self._cert_entry(bundle.name)
        if e is None:
            return False
        pem = e.findtext("public-key") or ""
        if "BEGIN CERTIFICATE" not in pem:
            return False
        got = x509.load_pem_x509_certificate(pem.encode()).fingerprint(hashes.SHA256()).hex()
        has_key = e.find("private-key") is not None
        return got == bundle.sha256 and has_key

    def bind(self, name, binding):
        t = binding.get("type")
        if t == "cert-references":
            return self._bind_refs(name, binding)
        if t not in ("ssl-tls-profile", "management"):
            return super().bind(name, binding)
        prof = binding["name"]
        xp = f"{self.base}/ssl-tls-service-profile/entry[@name={quoteattr(prof)}]"
        cur = self._api({"type": "config", "action": "get", "xpath": xp})
        entry = cur.find(".//entry")
        prev = entry.findtext("certificate") if entry is not None else None
        if entry is None and not binding.get("create"):
            raise AdapterError(f"SSL/TLS service profile '{prof}' does not exist (set binding.create to make it)")
        if entry is None:
            mn = binding.get("min_version", "tls1-2")
            self._api({"type": "config", "action": "set", "xpath": f"{self.base}/ssl-tls-service-profile",
                       "element": f"<entry name={quoteattr(prof)}><certificate>{escape(name)}</certificate><protocol-settings><min-version>{mn}</min-version><max-version>tls1-3</max-version></protocol-settings></entry>"})
        else:
            self._api({"type": "config", "action": "edit", "xpath": f"{xp}/certificate", "element": f"<certificate>{escape(name)}</certificate>"})
        self.log(f"panos: profile {prof} -> {name} (was {prev})")
        if t == "ssl-tls-profile":
            return prev
        mcur = self._api({"type": "config", "action": "get", "xpath": self.mgmt_xpath}, check=False)
        prev_mgmt = (mcur.findtext(".//ssl-tls-service-profile") or "").strip() or None
        if prev_mgmt != prof:
            self._api({"type": "config", "action": "set", "xpath": self.mgmt_xpath.rsplit("/", 1)[0],
                       "element": f"<ssl-tls-service-profile>{escape(prof)}</ssl-tls-service-profile>"})
        self.log(f"panos: management ssl-tls-service-profile -> {prof} (was {prev_mgmt or 'default certificate'})")
        import json as _j
        return _j.dumps({"cert": prev, "profile_existed": entry is not None, "mgmt": prev_mgmt})

    def _profiles(self):
        r = self._api({"type": "config", "action": "get", "xpath": f"{self.base}/ssl-tls-service-profile"}, check=False)
        return {e.get("name"): e.findtext("certificate") for e in r.iter("entry")}

    def _bind_refs(self, name, binding):
        olds = {c for c in (binding.get("match_cert"), binding.get("_current")) if c and c != name}
        if not olds:
            raise AdapterError("cert-references needs binding.match_cert (the certificate to replace) on the first deploy")
        hit = [(p, c) for p, c in self._profiles().items() if c in olds]
        if not hit and not binding.get("allow_none"):
            raise AdapterError(f"no SSL/TLS service profile uses {sorted(olds)}")
        for p, c in hit:
            self._api({"type": "config", "action": "edit", "xpath": f"{self.base}/ssl-tls-service-profile/entry[@name={quoteattr(p)}]/certificate",
                       "element": f"<certificate>{escape(name)}</certificate>"})
            self.log(f"panos: profile {p}: {c} -> {name}")
        self._last_refs = [p for p, _ in hit]
        import json as _j
        return _j.dumps({"refs": hit})

    def bound_ok(self, bundle, binding):
        if binding.get("type") == "cert-references" and getattr(self, "_last_refs", None) is not None:
            cur = self._profiles()
            bad = [p for p in self._last_refs if cur.get(p) != bundle.name]
            self.log(f"panos: {len(self._last_refs) - len(bad)}/{len(self._last_refs)} profiles now use {bundle.name}")
            if bad:
                return False
        return super().bound_ok(bundle, binding)

    def rollback(self, prev, binding):
        """Undo bind(): restore the previous certificate in the profile and, for 'management', the previous
        management profile reference (or none = the device's default certificate). Then commit."""
        import json as _j
        if binding.get("type") == "cert-references":
            for p, c in (_j.loads(prev) if prev else {"refs": []})["refs"]:
                self._api({"type": "config", "action": "edit", "xpath": f"{self.base}/ssl-tls-service-profile/entry[@name={quoteattr(p)}]/certificate",
                           "element": f"<certificate>{escape(c)}</certificate>"})
                self.log(f"panos: rollback profile {p} -> {c}")
            self.commit("ACR rollback")
            return
        prof = binding["name"]
        xp = f"{self.base}/ssl-tls-service-profile/entry[@name={quoteattr(prof)}]"
        if binding.get("type") == "management":
            p = _j.loads(prev) if prev else {"cert": None, "profile_existed": False, "mgmt": None}
            if p.get("mgmt") and p["mgmt"] != prof:
                self._api({"type": "config", "action": "set", "xpath": self.mgmt_xpath.rsplit("/", 1)[0],
                           "element": f"<ssl-tls-service-profile>{escape(p['mgmt'])}</ssl-tls-service-profile>"})
            elif not p.get("mgmt"):
                self._api({"type": "config", "action": "delete", "xpath": self.mgmt_xpath}, check=False)
            if p.get("profile_existed") and p.get("cert"):
                self._api({"type": "config", "action": "edit", "xpath": f"{xp}/certificate", "element": f"<certificate>{escape(p['cert'])}</certificate>"})
            elif not p.get("profile_existed"):
                self._api({"type": "config", "action": "delete", "xpath": xp}, check=False)
            self.log(f"panos: rollback management -> {p.get('mgmt') or 'default certificate'}")
        elif prev:
            self._api({"type": "config", "action": "edit", "xpath": f"{xp}/certificate", "element": f"<certificate>{escape(prev)}</certificate>"})
            self.log(f"panos: rollback profile {prof} -> {prev}")
        else:
            return
        self.commit("ACR rollback")

    def remove(self, name):
        self.guard_name(name)
        self._api({"type": "config", "action": "delete", "xpath": f"{self.base}/certificate/entry[@name={quoteattr(name)}]"})
        self.log(f"panos: deleted {name} from candidate")

    def _job(self, root, what, timeout=900):
        job = root.findtext(".//job")
        if not job:
            msg = " ".join(t.strip() for t in root.itertext() if t.strip())
            if "no changes" in msg.lower() or "There are no changes" in msg:
                self.log(f"panos: {what}: nothing to commit")
                return None
            raise AdapterError(f"{what}: no job id ({msg[:200]})")
        end = time.time() + timeout
        while time.time() < end:
            try:
                j = self._op(f"<show><jobs><id>{job}</id></jobs></show>")
            except (httpx.HTTPError, AdapterError) as e:  # the management web server restarts when its certificate changes
                self.log(f"panos: {what} job {job}: API not answering yet ({type(e).__name__}); retrying")
                time.sleep(10)
                continue
            if j.findtext(".//job/status") == "FIN":
                res = j.findtext(".//job/result")
                det = j.find(".//job/details")
                details = " ".join(t.strip() for t in det.itertext() if t.strip()) if det is not None else ""
                if res != "OK":
                    raise AdapterError(f"{what} job {job} {res}: {details[:300]}")
                self.log(f"panos: {what} job {job} OK")
                return job
            time.sleep(5)
        raise AdapterError(f"{what} job {job} timed out")

    def _admin(self):
        a = self.settings.get("admin") or self.creds.get("username")
        if not a:
            raise AdapterError("set settings.admin (the API admin's username) so ACR can commit only its own changes")
        return a

    def pending_admins(self) -> list[str]:
        r = self._op("<show><config><list><admins></admins></list></config></show>")
        return [e.findtext("name") or e.text or "" for e in r.iter("entry")] + [m.text for m in r.iter("member") if m.text]

    def commit(self, note=""):
        admin = self._admin()
        others = [a for a in self.pending_admins() if a and a != admin]
        if others:
            self.log(f"panos: other admins have uncommitted changes ({len(others)}); partial commit keeps them out")
        desc = escape((note or "ACR certificate rotation")[:500])
        self._job(self._api({"type": "commit", "cmd": f"<commit><partial><admin><member>{escape(admin)}</member></admin></partial><description>{desc}</description></commit>"}), "commit")
        if self.panorama:
            serials = self.ha_push_serials(self.settings.get("devices") or [])
            if not serials:
                self.log("panos: no device serials set; template is committed on Panorama but not pushed")
                return
            dev = "".join(f"<member>{escape(s)}</member>" for s in serials)
            if self.settings.get("template_stack"):
                cmd = f"<commit-all><template-stack><name>{escape(self.settings['template_stack'])}</name><device>{dev}</device></template-stack></commit-all>"
            else:
                cmd = f"<commit-all><template><name>{escape(self.settings['template'])}</name><device>{dev}</device></template></commit-all>"
            self._job(self._api({"type": "commit", "action": "all", "cmd": cmd}), "template push")
        else:
            self.ha_sync()

    def inventory(self):
        from .base import pem_row
        rows = []
        root = self._api({"type": "config", "action": "get", "xpath": f"{self.base}/certificate"})
        profs = self._api({"type": "config", "action": "get", "xpath": f"{self.base}/ssl-tls-service-profile"}, check=False)
        used = {}
        refs = self.profile_references()
        for p in profs.iter("entry"):
            c = p.findtext("certificate")
            if c:
                users = refs.get(p.get("name"), [])
                used.setdefault(c, []).append(f"ssl-tls-profile {p.get('name')}" + (f" ({', '.join(users)})" if users else " (unreferenced)"))
        for e in root.iter("entry"):
            if e.find("public-key") is None:
                continue
            rows.append(pem_row(e.get("name"), e.findtext("public-key") or "", has_key=e.find("private-key") is not None,
                                ca=(e.findtext("ca") == "yes"), used_by=used.get(e.get("name"), []),
                                location=("template " + self.settings["template"]) if self.panorama else "shared"))
        return rows

    def profile_references(self) -> dict:
        """Which services use each SSL/TLS service profile: management, GlobalProtect portals and gateways,
        Captive Portal / Authentication Portal. {profile: ["management", "gp-portal NAME", ...]}"""
        out = {}
        try:
            m = self._api({"type": "config", "action": "get", "xpath": self.mgmt_xpath}, check=False)
            mp = (m.findtext(".//ssl-tls-service-profile") or "").strip()
            if mp:
                out.setdefault(mp, []).append("management")
        except Exception:
            pass
        if self.settings.get("mode") == "panorama-local":
            return out
        root = self.base if self.panorama else "/config/devices/entry[@name='localhost.localdomain']"
        for xp, label in ((f"{root}//global-protect-portal/entry", "gp-portal"), (f"{root}//global-protect-gateway/entry", "gp-gateway"),
                          (f"{root}//captive-portal", "captive-portal"), (f"{root}//authentication-portal", "auth-portal")):
            try:
                r = self._api({"type": "config", "action": "get", "xpath": xp}, check=False)
            except Exception:
                continue
            for e in r.iter():
                if e.tag == "ssl-tls-service-profile" and (e.text or "").strip():
                    out.setdefault(e.text.strip(), []).append(label)
        return out

    def discover_bindings(self) -> list[dict]:
        """One row per (profile, certificate) with what uses the profile, for the GUI/API binding list."""
        refs = self.profile_references()
        return [{"type": "ssl-tls-profile", "name": p, "certificate": c, "used_by": refs.get(p, [])} for p, c in self._profiles().items()]


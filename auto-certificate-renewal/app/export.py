"""Manual fallback: generate a CSR, sign a device CSR, import a signed certificate, and export certificates
in device formats, with per-vendor upload instructions.

Policy for exporting private keys (every export is audited, see Exporter.export):
  * needs the 'export_key' permission (admin role by default; 'approver' when settings_kv key_export_role=approver)
  * needs a password of 12+ characters; key material only leaves ACR encrypted (PKCS#12 or encrypted PKCS#8)
  * settings_kv key_export=deny blocks it entirely
  * FIPS-strict (ACR_KEY_STORAGE=fips/pkcs11/tpm, or settings_kv fips_strict=on): key export is blocked unless
    settings_kv key_export=allow-fips is set, and the legacy 3DES/SHA-1 PKCS#12 is always refused
Certificate-only formats (PEM, chain, full chain, DER) need only the 'read' permission.
"""
import os

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from . import audit, certs

CERT_FORMATS = {"pem-cert": ("cert.pem", "application/x-pem-file"), "pem-chain": ("chain.pem", "application/x-pem-file"),
                "fullchain": ("fullchain.pem", "application/x-pem-file"), "der": ("cert.der", "application/pkix-cert")}
KEY_FORMATS = {"pem-key": ("key.pem", "application/x-pem-file"), "pkcs12": ("pfx", "application/x-pkcs12"),
               "java-pkcs12": ("keystore.p12", "application/x-pkcs12"), "bundle-zip": ("zip", "application/zip")}
FORMATS = {**CERT_FORMATS, **KEY_FORMATS}

INSTRUCTIONS = {
    "panos": ("pkcs12", "Device > Certificate Management > Certificates > Import: Certificate Type 'Local', File Format 'PKCS12', "
              "check 'Import private key', enter the export password. Import each intermediate separately as Base64 (pem-chain). "
              "Then select the certificate in an SSL/TLS Service Profile and Commit."),
    "fortigate": ("pkcs12", "System > Certificates > Create/Import > Certificate > Import Certificate, Type 'PKCS #12 Certificate', "
                  "upload the .pfx and the password. Import intermediates under Remote CA / CA Certificate (pem-chain)."),
    "f5": ("pkcs12", "System > Certificate Management > Traffic Certificate Management > SSL Certificate List > Import: "
           "Import Type 'PKCS 12 (IIS)', upload the .pfx and password. Import the chain as Certificate (pem-chain), "
           "then set Certificate/Key/Chain on the client-ssl profile."),
    "iis": ("pkcs12", "Import-PfxCertificate -FilePath site.pfx -CertStoreLocation Cert:\\LocalMachine\\My -Password (Read-Host -AsSecureString), "
            "then IIS Manager > Site > Bindings > https > SSL certificate. Requires Windows Server 2019+ for AES-256 PFX; use the "
            "legacy option only for 2016 and older."),
    "cisco-iosxe": ("pkcs12", "copy the .pfx to flash:, then `crypto pki import TP pkcs12 flash:site.pfx password <pw>` and "
                    "`ip http secure-trustpoint TP`. Some IOS XE builds reject ECDSA PKCS#12: use an RSA key."),
    "cisco-asa": ("pkcs12", "`crypto ca import TP pkcs12 <pw>` and paste the base64 of the .pfx, then `ssl trust-point TP outside`. "
                  "Older ASA images need the legacy PKCS#12 option."),
    "ftd": ("pkcs12", "FDM: Objects > Certificates > Add Internal Certificate > Upload Certificate and Key (fullchain + pem-key), or FMC: "
            "Objects > PKI > Internal Certs > Add > PKCS12."),
    "pfsense": ("pem", "System > Cert. Manager > Certificates > Add/Sign > Method 'Import an existing Certificate': paste fullchain and "
                "the decrypted key (`openssl pkey -in key.pem`), then System > Advanced > SSL/TLS Certificate."),
    "vyos": ("pem", "`set pki certificate NAME certificate '<base64 body>'` and `... private key '<base64 body>'` (decrypt the key "
             "first), then `set service https certificates certificate NAME` and commit."),
    "mikrotik": ("pem", "/file upload cert + key, then `/certificate import file-name=cert.pem` and `... file-name=key.pem passphrase=<pw>`, "
                 "and `/ip service set www-ssl certificate=<name>`."),
    "nginx": ("pem", "ssl_certificate fullchain.pem; ssl_certificate_key key.pem (decrypt: `openssl pkey -in key.pem -out key.pem`, "
              "chmod 600); `nginx -t && systemctl reload nginx`."),
    "apache": ("pem", "SSLCertificateFile fullchain.pem; SSLCertificateKeyFile key.pem (decrypted, chmod 600); "
               "`apachectl configtest && systemctl reload apache2`."),
    "haproxy": ("pem", "cat fullchain.pem key.pem > site.pem (decrypted key, chmod 600) and `bind :443 ssl crt site.pem`."),
    "tomcat": ("java-pkcs12", "<Certificate certificateKeystoreFile=\"conf/keystore.p12\" certificateKeystoreType=\"PKCS12\" "
               "certificateKeystorePassword=\"...\" certificateKeyAlias=\"acr\"/>. For a legacy JKS: "
               "`keytool -importkeystore -srckeystore keystore.p12 -srcstoretype PKCS12 -destkeystore keystore.jks -deststoretype JKS`."),
    "vcenter": ("pem", "Administration > Certificates > Certificate Management > Machine SSL > Actions > Import and Replace: "
                "'Replace with external CA certificate (requires private key)': cert = pem-cert, chain = pem-chain, key = decrypted key."),
    "netscaler": ("pem", "Traffic Management > SSL > Certificates > Server Certificates > Install: upload cert + key (key password supported)."),
    "checkpoint": ("pkcs12", "SmartConsole > Objects > Server Certificates (HTTPS Inspection) > New > import the .p12, then publish and install policy."),
    "kubernetes": ("pem", "kubectl create secret tls NAME --cert=fullchain.pem --key=key.pem (decrypted) -n NAMESPACE"),
}


class ExportDenied(Exception):
    pass


def fips_strict(svc) -> bool:
    mode = (getattr(svc.cfg, "key_storage", "") or os.environ.get("ACR_KEY_STORAGE") or "standard").lower()
    return mode in ("fips", "pkcs11", "tpm") or svc.setting("fips_strict", "off") == "on"


class Exporter:
    """Mixin-free helper: Exporter(svc).export(...)."""

    def __init__(self, svc):
        self.svc = svc

    # --- policy
    def check_key_export(self, p, fmt, legacy=False, password=""):
        s = self.svc
        need = "approver" if s.setting("key_export_role", "admin") == "approver" else "admin"
        from .rbac import RANK
        if RANK[p["role"]] < RANK[need]:
            audit.record(s.db, p["username"], "authz.denied", "export_key", {"format": fmt})
            raise ExportDenied(f"{p['username']} ({p['role']}) may not export private keys (needs {need})")
        pol = s.setting("key_export", "allow")
        if pol == "deny":
            raise ExportDenied("private key export is disabled by policy (key_export=deny)")
        if fips_strict(s):
            if legacy:
                raise ExportDenied("legacy 3DES/SHA-1 PKCS#12 is not allowed in FIPS mode")
            if pol != "allow-fips":
                raise ExportDenied("private key export is blocked in FIPS-strict mode (set key_export=allow-fips to permit encrypted export)")
        if len(password or "") < 12:
            raise ExportDenied("export password must be at least 12 characters")

    # --- export
    def export(self, p, cert_ref, fmt, password="", legacy=False, version_id=None, alias="acr") -> tuple[str, bytes, str, list[str]]:
        """Return (filename, data, mime, warnings). Audited."""
        s = self.svc
        if fmt not in FORMATS:
            raise ValueError(f"format must be one of {sorted(FORMATS)}")
        c = s._cert(cert_ref)
        s.require(p, "read", [c["team"]] if c["team"] else [])
        v = (s.db.q("SELECT * FROM cert_versions WHERE id=? AND cert_id=?", (version_id, c["id"]), one=True) if version_id
             else s.latest_version(c["id"]))
        if not v:
            raise ValueError("certificate has no issued version yet")
        warnings = []
        if fmt in KEY_FORMATS and (v["key_enc"] or "").startswith("device:"):
            raise ExportDenied(f"the private key of version {v['id']} was generated on {v['key_enc'][7:]} and never left it; export the certificate only")
        if fmt in KEY_FORMATS:
            self.check_key_export(p, fmt, legacy, password)
            if legacy:
                warnings.append("LEGACY PKCS#12 (3DES + SHA-1 MAC): weak encryption, only for devices that cannot read AES-256 PKCS#12. "
                                "Delete the file after import.")
        b = s.bundle(c, v)
        base = f"{c['name']}-v{v['id']}"
        if fmt == "pem-cert":
            data = b.cert_pem
        elif fmt == "pem-chain":
            data = b.chain_pem
        elif fmt == "fullchain":
            data = b.fullchain_pem()
        elif fmt == "der":
            data = b.cert.public_bytes(serialization.Encoding.DER)
        elif fmt == "pem-key":
            data = b.key_pem_encrypted(password)
        elif fmt in ("pkcs12", "java-pkcs12"):
            data = self._p12(b, password, legacy, alias if fmt == "java-pkcs12" else None)
        else:  # bundle-zip: cert, chain, fullchain, encrypted key, PKCS#12, README
            import io
            import zipfile
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
                z.writestr(f"{base}.cert.pem", b.cert_pem)
                z.writestr(f"{base}.chain.pem", b.chain_pem)
                z.writestr(f"{base}.fullchain.pem", b.fullchain_pem())
                z.writestr(f"{base}.key.pem", b.key_pem_encrypted(password))
                z.writestr(f"{base}.pfx", self._p12(b, password, legacy, None))
                z.writestr("README.txt", readme(c, v))
            data = buf.getvalue()
        ext, mime = FORMATS[fmt]
        fname = f"{base}.{ext}" if "." not in ext else f"{base}.{ext}"
        audit.record(s.db, p["username"], "cert.key_exported" if fmt in KEY_FORMATS else "cert.exported", c["name"],
                     {"version": v["id"], "format": fmt, "legacy": bool(legacy), "sha256": v["sha256"]})
        return fname, data, mime, warnings

    @staticmethod
    def _p12(b, password, legacy, alias):
        if not alias:
            return b.pkcs12(password, legacy=legacy)
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.serialization import pkcs12
        enc = (serialization.PrivateFormat.PKCS12.encryption_builder().kdf_rounds(100_000)
               .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC).hmac_hash(hashes.SHA256()).build(password.encode()))
        return pkcs12.serialize_key_and_certificates(alias.encode(), certs.load_key(b.key_pem), b.cert, b.chain or None, enc)

    # --- CSR flows
    def generate_csr(self, p, cert_ref) -> bytes:
        """Server-side key: ACR makes the key (kept encrypted as the certificate's pending key) and returns the CSR.
        Bring the signed certificate back with import_signed()."""
        s = self.svc
        c = s._cert(cert_ref)
        s.require(p, "edit", [c["team"]] if c["team"] else [])
        key = certs.new_key(c["key_type"])
        import json
        names = [c["common_name"]] + [x for x in json.loads(c["sans"]) if x != c["common_name"]]
        csr = certs.make_csr(key, c["common_name"], names)
        s.db.ex("UPDATE certificates SET pending_key_enc=? WHERE id=?", (s.vault.seal(certs.key_pem(key)), c["id"]))
        audit.record(s.db, p["username"], "cert.csr_generated", c["name"], {"names": names, "key_type": c["key_type"]})
        return csr

    def import_signed(self, p, cert_ref, cert_pem: bytes, chain_pem: bytes = b"") -> int:
        """Store a certificate signed from generate_csr() as a new version (its key must match the pending key)."""
        s = self.svc
        c = s._cert(cert_ref)
        s.require(p, "edit", [c["team"]] if c["team"] else [])
        if not c["pending_key_enc"]:
            raise ValueError("no pending CSR for this certificate: run generate-csr first")
        blob = cert_pem + b"\n" + (chain_pem or b"")
        parts = certs.split_pem_chain(blob)
        leaf, chain = parts[0], b"".join(parts[1:])
        key = certs.load_key(s.vault.open(c["pending_key_enc"]))
        if not certs.key_matches(leaf, key):
            raise ValueError("certificate does not match the pending key")
        ci = certs.info(leaf)
        from .issuers.base import renew_at_default
        from .util import now_iso
        vid = s.db.ex("""INSERT INTO cert_versions(cert_id,serial,sha256,not_before,not_after,cert_pem,chain_pem,key_enc,renew_at,issued)
                         VALUES(?,?,?,?,?,?,?,?,?,?)""",
                      (c["id"], ci.serial, ci.sha256, ci.not_before.isoformat(), ci.not_after.isoformat(), leaf.decode(), chain.decode(),
                       c["pending_key_enc"], renew_at_default(leaf, c["renew_before_days"]).isoformat(), now_iso()))
        s.db.ex("UPDATE certificates SET pending_key_enc=NULL WHERE id=?", (c["id"],))
        audit.record(s.db, p["username"], "cert.imported_signed", c["name"], {"version": vid, "serial": ci.serial, "sha256": ci.sha256})
        return vid

    def sign_device_csr(self, p, cert_ref, csr_pem: bytes) -> tuple[bytes, bytes]:
        """Device-side key: the device made the key and CSR; ACR has the certificate's issuer sign it and returns
        (leaf, chain). No key passes through ACR, so nothing is stored as a deployable version."""
        s = self.svc
        c = s._cert(cert_ref)
        s.require(p, "edit", [c["team"]] if c["team"] else [])
        csr = x509.load_pem_x509_csr(csr_pem)
        if not csr.is_signature_valid:
            raise ValueError("CSR signature is invalid")
        try:
            names = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            names = [a.value for a in csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)]
        import json
        allowed = {c["common_name"], *json.loads(c["sans"])}
        extra = set(names) - allowed
        if extra:
            raise ValueError(f"CSR asks for names not on this certificate: {sorted(extra)}")
        from cryptography.hazmat.primitives.asymmetric import ec, rsa
        from .cryptopolicy import check_key_type
        pk = csr.public_key()
        if isinstance(pk, rsa.RSAPublicKey):
            kt = f"rsa{pk.key_size}"
        elif isinstance(pk, ec.EllipticCurvePublicKey):
            kt = {"secp256r1": "ec256", "secp384r1": "ec384"}.get(pk.curve.name, pk.curve.name)
        else:
            kt = type(pk).__name__
        check_key_type(kt)  # raises if the device made a key the policy does not allow
        out = s.issuer_obj(c["issuer_id"]).issue(csr_pem, names, c["profile"], log=lambda m: None)
        audit.record(s.db, p["username"], "cert.device_csr_signed", c["name"], {"names": names, "sha256": certs.info(out.cert_pem).sha256})
        return out.cert_pem, out.chain_pem


def readme(c, v) -> str:
    lines = [f"Auto-Certificate-Renewal export: {c['name']} version {v['id']}", f"Subject CN: {c['common_name']}",
             f"Serial: {v['serial']}", f"SHA-256: {v['sha256']}", f"Expires: {v['not_after']}", "",
             "The private key files are encrypted with the export password. Delete them after import.", "", "Vendor instructions:"]
    for k, (fmt, txt) in INSTRUCTIONS.items():
        lines.append(f"- {k} (use {fmt}): {txt}")
    return "\n".join(lines) + "\n"

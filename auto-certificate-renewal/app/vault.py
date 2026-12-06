"""Encryption at rest for private keys and credentials: AES-256-GCM envelope encryption (FIPS 197, SP 800-38D).

Every secret gets its own random 256-bit data-encryption key (DEK). The DEK encrypts the secret, and a
key-encryption key (KEK) wraps the DEK. The KEK never sits in the database. Where it lives depends on the
key-storage mode (ACR_KEY_STORAGE; details in docs/KEY-STORAGE.md):

  standard  KEK = 32 random bytes from ACR_MASTER_KEY_FILE / ACR_MASTER_KEY / <data>/master.key (0600)
  fips      same KEK, but ACR refuses to start unless the kernel and OpenSSL are in FIPS mode
  pkcs11    KEK is a non-extractable AES-256 key inside an HSM; DEKs are wrapped with CKM_AES_GCM there
  tpm       KEK file sealed with `systemd-creds encrypt --with-key=tpm2` (or host+tpm2), unsealed at start

Token formats: "v3:" + base64url(JSON {k: kek id, w: wrapped DEK, n: nonce, c: ciphertext+tag});
legacy "v2:" (single-key AES-GCM) is still read, and `acr keystore-rewrap` upgrades it.
DEK bytes are held in a bytearray and overwritten after use (best effort; CPython may keep copies).
"""
import base64
import hashlib
import json
import os
import subprocess
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AAD = b"acr-vault-v2"
AAD3 = b"acr-vault-v3"
MODES = ("standard", "fips", "pkcs11", "tpm")


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _decode_key(raw: bytes) -> bytes:
    raw = raw.strip()
    for dec in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            k = dec(raw + b"=" * (-len(raw) % 4))
            if len(k) == 32:
                return k
        except Exception:
            pass
    raise ValueError("ACR master key must be 32 random bytes, base64 encoded (python -c \"import os,base64;print(base64.b64encode(os.urandom(32)).decode())\")")


def zeroize(buf: bytearray):
    for i in range(len(buf)):
        buf[i] = 0


# ------------------------------------------------------------------ KEK providers
class SoftKEK:
    """KEK held in process memory, loaded from a file or env var outside the database."""
    name = "software"

    def __init__(self, key: bytes):
        k = _decode_key(key)
        self.kid = hashlib.sha256(b"acr-kek-id" + k).hexdigest()[:16]
        self._a = AESGCM(k)

    def wrap(self, dek: bytes) -> bytes:
        n = os.urandom(12)
        return n + self._a.encrypt(n, dek, b"acr-dek")

    def unwrap(self, blob: bytes) -> bytes:
        return self._a.decrypt(blob[:12], blob[12:], b"acr-dek")

    def legacy_open(self, raw: bytes) -> bytes:
        return self._a.decrypt(raw[:12], raw[12:], AAD)


class Pkcs11KEK:
    """KEK is a non-extractable AES key on a PKCS#11 token (HSM, SoftHSM, YubiHSM, Luna, nShield...)."""
    name = "pkcs11"

    def __init__(self, lib: str, token_label: str, key_label: str, pin: str):
        import pkcs11
        from pkcs11 import KeyType, ObjectClass
        self._pkcs11 = pkcs11
        self._lib = pkcs11.lib(lib)
        self._token = self._lib.get_token(token_label=token_label)
        self._pin, self._label = pin, key_label
        with self._token.open(user_pin=pin) as s:
            try:
                k = s.get_key(object_class=ObjectClass.SECRET_KEY, key_type=KeyType.AES, label=key_label)
            except pkcs11.NoSuchKey:
                raise ValueError(f"PKCS#11 token {token_label!r} has no AES key labelled {key_label!r} (create it with `acr keystore-init`)")
            self.kid = "p11:" + hashlib.sha256((token_label + "/" + key_label).encode()).hexdigest()[:12]

    @staticmethod
    def create_key(lib: str, token_label: str, key_label: str, pin: str):
        import pkcs11
        from pkcs11 import Attribute, KeyType
        tok = pkcs11.lib(lib).get_token(token_label=token_label)
        with tok.open(user_pin=pin, rw=True) as s:
            s.generate_key(KeyType.AES, 256, label=key_label, store=True,
                           template={Attribute.SENSITIVE: True, Attribute.EXTRACTABLE: False})

    def _key(self, s):
        from pkcs11 import KeyType, ObjectClass
        return s.get_key(object_class=ObjectClass.SECRET_KEY, key_type=KeyType.AES, label=self._label)

    @staticmethod
    def _gcm(n):
        try:
            from pkcs11.mechanisms import GCMParams  # python-pkcs11 >= 0.8
            return GCMParams(n, b"acr-dek", 128)
        except ImportError:
            return (n, b"acr-dek", 128)

    def wrap(self, dek: bytes) -> bytes:
        from pkcs11 import Mechanism
        n = os.urandom(12)
        with self._token.open(user_pin=self._pin) as s:
            return n + self._key(s).encrypt(dek, mechanism=Mechanism.AES_GCM, mechanism_param=self._gcm(n))

    def unwrap(self, blob: bytes) -> bytes:
        from pkcs11 import Mechanism
        with self._token.open(user_pin=self._pin) as s:
            return self._key(s).decrypt(blob[12:], mechanism=Mechanism.AES_GCM, mechanism_param=self._gcm(blob[:12]))

    def legacy_open(self, raw):
        raise ValueError("v2 secrets need the old software master key; run `acr keystore-rewrap --from-key-file`")


def tpm_unseal(path: str) -> bytes:
    """KEK sealed by systemd-creds (TPM2-bound when created with --with-key=tpm2 or host+tpm2)."""
    r = subprocess.run(["systemd-creds", "decrypt", "--name=acr-kek", path, "-"], capture_output=True, timeout=30)
    if r.returncode != 0:
        raise ValueError(f"systemd-creds could not unseal the ACR KEK: {r.stderr.decode(errors='replace')[:200]}")
    return r.stdout


# ------------------------------------------------------------------ vault
class Vault:
    def __init__(self, key_or_kek, mode: str = "standard", legacy: SoftKEK | None = None):
        self.kek = key_or_kek if hasattr(key_or_kek, "wrap") else SoftKEK(key_or_kek)
        self.mode = mode
        self.legacy = legacy or (self.kek if isinstance(self.kek, SoftKEK) else None)

    @classmethod
    def from_settings(cls, s) -> "Vault":
        mode = (getattr(s, "key_storage", "") or os.environ.get("ACR_KEY_STORAGE") or "standard").lower()
        if mode not in MODES:
            raise ValueError(f"ACR_KEY_STORAGE must be one of {MODES}")
        if mode == "fips":
            from .cryptopolicy import fips_status
            st = fips_status()
            if not st["validated"]:
                raise SystemExit("ACR_KEY_STORAGE=fips but the kernel/OpenSSL FIPS provider is not active (docs/KEY-STORAGE.md)")
        if mode == "pkcs11":
            pin = os.environ.get("ACR_PKCS11_PIN") or Path(os.environ["ACR_PKCS11_PIN_FILE"]).read_text().strip()
            kek = Pkcs11KEK(os.environ["ACR_PKCS11_LIB"], os.environ["ACR_PKCS11_TOKEN"], os.environ.get("ACR_PKCS11_KEY", "acr-kek"), pin)
            legacy = None
            if s.master_key_file and Path(s.master_key_file).exists():
                legacy = SoftKEK(Path(s.master_key_file).read_bytes())
            return cls(kek, mode, legacy)
        if mode == "tpm":
            return cls(SoftKEK(tpm_unseal(os.environ.get("ACR_TPM_KEK_FILE", str(Path(s.data_dir) / "kek.cred")))), mode)
        return cls(_soft_key(s), mode)

    def describe(self) -> dict:
        return {"mode": self.mode, "kek": self.kek.name, "kek_id": self.kek.kid, "cipher": "AES-256-GCM envelope (per-secret DEK)"}

    def seal(self, data: bytes | str) -> str:
        if isinstance(data, str):
            data = data.encode()
        dek = bytearray(os.urandom(32))
        try:
            n = os.urandom(12)
            c = AESGCM(bytes(dek)).encrypt(n, data, AAD3)
            w = self.kek.wrap(bytes(dek))
        finally:
            zeroize(dek)
        return "v3:" + _b64(json.dumps({"k": self.kek.kid, "w": _b64(w), "n": _b64(n), "c": _b64(c)}, separators=(",", ":")).encode())

    def open(self, token: str) -> bytes:
        try:
            if token.startswith("v3:"):
                o = json.loads(_unb64(token[3:]))
                if o["k"] != self.kek.kid:
                    raise ValueError(f"secret was sealed with KEK {o['k']}, current KEK is {self.kek.kid}; run `acr keystore-rewrap`")
                dek = bytearray(self.kek.unwrap(_unb64(o["w"])))
                try:
                    return AESGCM(bytes(dek)).decrypt(_unb64(o["n"]), _unb64(o["c"]), AAD3)
                finally:
                    zeroize(dek)
            if token.startswith("v2:"):
                if not self.legacy:
                    raise ValueError("v2 secret needs the old software master key")
                return self.legacy.legacy_open(base64.urlsafe_b64decode(token[3:]))
        except InvalidTag as e:
            raise ValueError("cannot decrypt secret: wrong ACR key or damaged data") from e
        raise ValueError("unknown secret format")

    def seal_json(self, obj: dict) -> str:
        return self.seal(json.dumps(obj))

    def open_json(self, token: str) -> dict:
        return json.loads(self.open(token))


SECRET_COLUMNS = (("issuers", "secret_enc"), ("devices", "creds_enc"), ("cert_versions", "key_enc"), ("certificates", "pending_key_enc"))


# Secrets of the optional integrations (created on first use, so the table may not exist yet)
EXTRA_SECRET_COLUMNS = (("smtp_config", "password_enc"),)


def all_secret_columns(db) -> tuple:
    have = {r["name"] for r in db.q("SELECT name FROM sqlite_master WHERE type='table'")}
    return SECRET_COLUMNS + tuple(c for c in EXTRA_SECRET_COLUMNS if c[0] in have)


def rewrap(db, old: "Vault", new: "Vault") -> int:
    """Re-encrypt every stored secret from `old` to `new` (KEK rotation or mode change). Idempotent."""
    n = 0
    for table, col in all_secret_columns(db):
        for row in db.q(f"SELECT id, {col} v FROM {table} WHERE {col} IS NOT NULL AND {col} != ''"):
            tok = row["v"]
            if tok.startswith("v3:") and json.loads(_unb64(tok[3:]))["k"] == new.kek.kid:
                continue
            plain = bytearray(old.open(tok))
            try:
                db.ex(f"UPDATE {table} SET {col}=? WHERE id=?", (new.seal(bytes(plain)), row["id"]))
            finally:
                zeroize(plain)
            n += 1
    return n


def _soft_key(s) -> bytes:
    if s.master_key_file and Path(s.master_key_file).exists():
        return Path(s.master_key_file).read_bytes()
    if s.master_key:
        return s.master_key.encode()
    p = Path(s.data_dir) / "master.key"
    if not p.exists():
        old = os.umask(0o077)
        try:
            p.write_bytes(base64.b64encode(os.urandom(32)) + b"\n")
        finally:
            os.umask(old)
    os.chmod(p, 0o600)
    return p.read_bytes()

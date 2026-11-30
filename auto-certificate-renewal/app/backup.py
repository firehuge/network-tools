"""Encrypted backups of the ACR database and the vault key, with a key-encryption key (KEK) that never
lives on the ACR host.

The KEK is an X25519 key pair made with `acr backup-keygen`. Only the PUBLIC key goes on the ACR server;
the private key stays offline (or in a different system). Each backup file is encrypted to the public key:
ephemeral X25519 -> HKDF-SHA256 -> AES-256-GCM, with the header authenticated as AAD. So a stolen ACR host
or a stolen backup alone cannot read old backups.

The database and the vault key are written to SEPARATE files (acr-db-*.acrbk, acr-vaultkey-*.acrbk) so they
can be kept in different places: the DB alone is useless without the vault key (secrets are sealed).
Restore decrypts, checks SQLite integrity, checks that the vault key opens the DB's sealed secrets, and
only then writes files (0600), refusing to overwrite unless forced.
"""
import base64
import gzip
import hashlib
import json
import os
import sqlite3
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = b"ACRBK1\n"


class BackupError(Exception):
    pass


def keygen(private_out: str) -> str:
    """Write a new private key (PEM, 0600) and return the public key (one-line text) for the ACR host."""
    k = X25519PrivateKey.generate()
    fd = os.open(private_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return public_text(k.public_key())


def public_text(pub: X25519PublicKey) -> str:
    return "acr-backup-x25519:" + base64.b64encode(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def load_public(text: str) -> X25519PublicKey:
    text = text.strip()
    if not text.startswith("acr-backup-x25519:"):
        raise BackupError("not an ACR backup public key")
    return X25519PublicKey.from_public_bytes(base64.b64decode(text.split(":", 1)[1]))


def load_private(path: str) -> X25519PrivateKey:
    return serialization.load_pem_private_key(Path(path).read_bytes(), None)


def _fpr(pub: X25519PublicKey) -> str:
    return hashlib.sha256(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).hexdigest()[:16]


def _kdf(shared: bytes, salt: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt, b"acr-backup-v1").derive(shared)


def seal(data: bytes, pub: X25519PublicKey, kind: str, meta: dict | None = None) -> bytes:
    eph = X25519PrivateKey.generate()
    epub = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {"v": 1, "kind": kind, "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
              "recipient": _fpr(pub), "eph": base64.b64encode(epub).decode(), "salt": base64.b64encode(salt).decode(),
              "nonce": base64.b64encode(nonce).decode(), "sha256": hashlib.sha256(data).hexdigest(), "gzip": True, **(meta or {})}
    h = json.dumps(header, sort_keys=True).encode()
    ct = AESGCM(_kdf(eph.exchange(pub), salt)).encrypt(nonce, gzip.compress(data), h)
    return MAGIC + len(h).to_bytes(4, "big") + h + ct


def header(blob: bytes) -> dict:
    if not blob.startswith(MAGIC):
        raise BackupError("not an ACR backup file")
    n = int.from_bytes(blob[len(MAGIC):len(MAGIC) + 4], "big")
    return json.loads(blob[len(MAGIC) + 4:len(MAGIC) + 4 + n])


def open_blob(blob: bytes, priv: X25519PrivateKey) -> tuple[dict, bytes]:
    hd = header(blob)
    n = int.from_bytes(blob[len(MAGIC):len(MAGIC) + 4], "big")
    h, ct = blob[len(MAGIC) + 4:len(MAGIC) + 4 + n], blob[len(MAGIC) + 4 + n:]
    if hd["recipient"] != _fpr(priv.public_key()):
        raise BackupError(f"backup was made for KEK {hd['recipient']}, not this key ({_fpr(priv.public_key())})")
    epub = X25519PublicKey.from_public_bytes(base64.b64decode(hd["eph"]))
    try:
        data = AESGCM(_kdf(priv.exchange(epub), base64.b64decode(hd["salt"]))).decrypt(base64.b64decode(hd["nonce"]), ct, h)
    except Exception as e:
        raise BackupError("backup is corrupt or was tampered with (authentication failed)") from e
    data = gzip.decompress(data) if hd.get("gzip") else data
    if hashlib.sha256(data).hexdigest() != hd["sha256"]:
        raise BackupError("backup content hash mismatch")
    return hd, data


def _write0600(path: Path, data: bytes, force=False):
    if path.exists() and not force:
        raise BackupError(f"{path} exists; use --force to overwrite")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _db_bytes(db_path: Path) -> bytes:
    with tempfile.TemporaryDirectory() as td:
        out = Path(td) / "b.db"
        src, dst = sqlite3.connect(db_path), sqlite3.connect(out)
        with dst:
            src.backup(dst)
        src.close(); dst.close()
        return out.read_bytes()


def vault_key_material(cfg) -> tuple[bytes, dict]:
    """What has to be kept to reopen the vault. Software mode: the master key. HSM/TPM modes: the key never
    leaves the device, so the backup carries only a description (back the HSM/TPM up with its own tools)."""
    mode = (getattr(cfg, "key_storage", "") or os.environ.get("ACR_KEY_STORAGE") or "standard").lower()
    if mode in ("standard", "fips"):
        from .vault import _soft_key
        return _soft_key(cfg), {"mode": mode, "exportable": True}
    return json.dumps({"mode": mode, "note": "key is held in the HSM/TPM; back it up with the vendor tooling"}).encode(), {"mode": mode, "exportable": False}


def backup(cfg, recipient_text: str, out_dir: str, keep: int = 14, what=("db", "key")) -> list[str]:
    pub = load_public(recipient_text)
    out = Path(out_dir); out.mkdir(parents=True, exist_ok=True, mode=0o700)
    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    files = []
    if "db" in what:
        p = out / f"acr-db-{ts}.acrbk"; _write0600(p, seal(_db_bytes(cfg.db_path), pub, "db")); files.append(str(p))
    if "key" in what:
        km, meta = vault_key_material(cfg)
        p = out / f"acr-vaultkey-{ts}.acrbk"; _write0600(p, seal(km, pub, "vaultkey", meta)); files.append(str(p))
    for prefix in ("acr-db-", "acr-vaultkey-"):
        old = sorted(out.glob(prefix + "*.acrbk"))[:-keep] if keep else []
        for o in old:
            o.unlink()
    return files


def restore(identity: str, db_file: str, key_file: str | None, to_dir: str, force=False) -> dict:
    priv = load_private(identity)
    _, db = open_blob(Path(db_file).read_bytes(), priv)
    with tempfile.TemporaryDirectory() as td:
        t = Path(td) / "r.db"; t.write_bytes(db)
        c = sqlite3.connect(t)
        ok = c.execute("PRAGMA integrity_check").fetchone()[0]
        sealed = [r[0] for r in c.execute("SELECT creds_enc FROM devices WHERE creds_enc != '' LIMIT 3")] + \
                 [r[0] for r in c.execute("SELECT secret_enc FROM issuers WHERE secret_enc != '' LIMIT 3")]
        counts = {t_: c.execute(f"SELECT count(*) FROM {t_}").fetchone()[0] for t_ in ("certificates", "cert_versions", "devices", "targets", "audit")}
        c.close()
    if ok != "ok":
        raise BackupError(f"restored DB failed integrity_check: {ok}")
    res = {"integrity": ok, "rows": counts}
    km = None
    if key_file:
        hd, km = open_blob(Path(key_file).read_bytes(), priv)
        if hd.get("exportable", True):
            from .vault import SoftKEK, Vault
            v = Vault(SoftKEK(km))
            opened = 0
            for s in sealed:
                v.open(s); opened += 1  # raises if the key does not match this DB
            res["vault_key_matches"] = f"opened {opened} sealed secret(s)"
        else:
            res["vault_key_matches"] = "n/a (HSM/TPM mode)"; km = None
    d = Path(to_dir); d.mkdir(parents=True, exist_ok=True, mode=0o700)
    _write0600(d / "acr.db", db, force)
    if km is not None:
        _write0600(d / "master.key", km, force)
    res["written"] = str(d)
    return res

"""Self-backup on a FIPS-mode host (live finding, Rocky 9.9 FIPS, 2026-12-15): the FIPS provider has no scrypt, so an MMITBK1 backup
(scrypt + Fernet) cannot be opened there. The restore must say so (not "wrong passphrase"), a wrong passphrase must still say wrong
passphrase, and the legacy backup format must never be chosen on a FIPS host (it could not even be written). Script style, no network."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
for k in ("MMIT_FIPS_STRICT", "MMIT_BACKUP_CIPHER"): os.environ.pop(k, None)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from cryptography.exceptions import UnsupportedAlgorithm
from app.main import app
from app import fips
from app.p4 import selfbackup
def ok(m): print("PASS", m)

with TestClient(app):
    os.environ["MMIT_FIPS_STRICT"] = "0"; fips._S["t"] = 0
    real_kdf, real_host = selfbackup._kdf, fips.host_fips
    fips.host_fips = lambda: False
    selfbackup.set_cipher("legacy"); assert selfbackup.cipher_mode() == "legacy"
    blob = selfbackup.encrypt(b"payload", "correct horse battery")
    assert blob.startswith(selfbackup.MAGIC) and selfbackup.decrypt(blob, "correct horse battery") == b"payload"; ok("non-FIPS host: MMITBK1 written and read as before")
    try: selfbackup.decrypt(blob, "wrong passphrase!!"); raise AssertionError("wrong passphrase accepted")
    except ValueError as e: assert "wrong passphrase" in str(e), e
    ok("wrong passphrase on MMITBK1 still reports a wrong passphrase")

    def no_scrypt(pp, salt): raise UnsupportedAlgorithm("This version of OpenSSL does not support scrypt")
    selfbackup._kdf = no_scrypt
    try: selfbackup.decrypt(blob, "correct horse battery"); raise AssertionError("MMITBK1 opened without scrypt")
    except ValueError as e:
        m = str(e); assert "MMITBK1" in m and "FIPS" in m and "non-FIPS" in m and "wrong passphrase" not in m, m
    ok("FIPS host (no scrypt): MMITBK1 restore is refused with the FIPS reason, not 'wrong passphrase or damaged backup'")
    selfbackup._kdf = real_kdf

    fips.host_fips = lambda: True
    assert selfbackup.cipher_mode() == "aesgcm"
    b2 = selfbackup.encrypt(b"payload", "correct horse battery"); assert b2.startswith(selfbackup.MAGIC2) and selfbackup.decrypt(b2, "correct horse battery") == b"payload"
    ok("FIPS host with strict off and backup_cipher=legacy: new backups are MMITBK2 anyway")
    fips.host_fips = real_host; selfbackup.set_cipher("auto")
    os.environ["MMIT_FIPS_STRICT"] = "1"; fips._S["t"] = 0; selfbackup.set_cipher("legacy"); assert selfbackup.cipher_mode() == "aesgcm"; ok("FIPS-strict still forces MMITBK2")
    selfbackup.set_cipher("auto"); os.environ.pop("MMIT_FIPS_STRICT", None)
print("ALL PASS")

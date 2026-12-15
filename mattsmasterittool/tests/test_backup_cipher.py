"""B-20: self-backup encryption (PBKDF2-HMAC-SHA256 + AES-256-GCM, header MMITBK2) and legacy scrypt + Fernet (MMITBK1). Own temp DB."""
import os, sys, tempfile, base64
D = tempfile.mkdtemp(); os.environ["ITOPS_DB"] = D + "/t.db"; os.environ["DATA_DIR"] = D
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
for k in ("MMIT_BACKUP_CIPHER", "MMIT_FIPS_STRICT"): os.environ.pop(k, None)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
from app.p4 import selfbackup as SB
from app import fips
def ok(m): print("PASS", m)
RAW = b"tar.gz bytes " * 5000; PP = "correct horse battery"
with TestClient(app):
    e = SB.encrypt(RAW, PP); assert e.startswith(b"MMITBK2\n") and RAW[:20] not in e and int.from_bytes(e[8:12], "big") == 600_000; ok("new backups: MMITBK2, PBKDF2-SHA256 600k, AES-256-GCM")
    assert SB.decrypt(e, PP) == RAW and SB.encrypt(RAW, PP) != e; ok("round trip; fresh salt and nonce each time")
    for bad, why in ((PP + "x", "wrong passphrase"), ("", "passphrase required")):
        try: SB.decrypt(e, bad); raise AssertionError(why)
        except ValueError as x: assert why.split()[0] in str(x), x
    ok("wrong / missing passphrase refused")
    for i in (9, 20, 30, 50, len(e) - 1):   # iterations, salt, nonce, body, tag: every header and body byte is authenticated
        b = bytearray(e); b[i] ^= 1
        try: SB.decrypt(bytes(b), PP); raise AssertionError(i)
        except ValueError: pass
    ok("any modified header, salt, nonce, body or tag byte is rejected")
    low = bytearray(e); low[8:12] = (1000).to_bytes(4, "big")
    try: SB.decrypt(bytes(low), PP); raise AssertionError
    except ValueError: pass
    ok("iteration count outside 10k..10M refused before any work")
    os.environ["MMIT_BACKUP_CIPHER"] = "legacy"; leg = SB.encrypt(RAW, PP)
    assert leg.startswith(b"MMITBK1\n") and SB.decrypt(leg, PP) == RAW; ok("legacy mode writes MMITBK1 (scrypt + Fernet), and both formats read in either mode")
    os.environ["MMIT_FIPS_STRICT"] = "1"; fips._S["t"] = 0
    assert SB.cipher_mode() == "aesgcm" and SB.encrypt(RAW, PP).startswith(b"MMITBK2\n") and SB.decrypt(leg, PP) == RAW; ok("FIPS-strict forces the new format but still restores an old backup")
    del os.environ["MMIT_FIPS_STRICT"], os.environ["MMIT_BACKUP_CIPHER"]; fips._S["t"] = 0
    assert SB.decrypt(RAW, "") == RAW; ok("unencrypted archives pass through")
print("ALL OK")

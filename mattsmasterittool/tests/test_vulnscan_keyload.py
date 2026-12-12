"""SSH-key scan credentials load for ed25519, ecdsa and rsa (regression: base PKey.from_private_key raised TypeError)."""
import os, sys, tempfile
D = tempfile.mkdtemp(); os.environ.setdefault("ITOPS_DB", os.path.join(D, "t.db")); os.environ.setdefault("DATA_DIR", D)
for k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[k] = "0"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import paramiko
from cryptography.hazmat.primitives.asymmetric import ed25519, ec, rsa
from cryptography.hazmat.primitives import serialization as ser
from app.p4.vulnscan import load_pkey
def pem(k, fmt=ser.PrivateFormat.OpenSSH, enc=ser.NoEncryption()): return k.private_bytes(ser.Encoding.PEM, fmt, enc).decode()
assert isinstance(load_pkey(paramiko, pem(ed25519.Ed25519PrivateKey.generate())), paramiko.Ed25519Key)
assert isinstance(load_pkey(paramiko, pem(ec.generate_private_key(ec.SECP256R1()))), paramiko.ECDSAKey)
assert isinstance(load_pkey(paramiko, pem(rsa.generate_private_key(65537, 2048), ser.PrivateFormat.TraditionalOpenSSL)), paramiko.RSAKey)
print("PASS ed25519 / ecdsa / rsa scan keys load")
k = pem(ed25519.Ed25519PrivateKey.generate(), enc=ser.BestAvailableEncryption(b"lab-pass"))
assert isinstance(load_pkey(paramiko, k, "lab-pass"), paramiko.Ed25519Key)
try: load_pkey(paramiko, k); raise SystemExit("expected passphrase error")
except ValueError as e: assert "passphrase" in str(e)
try: load_pkey(paramiko, "not a key"); raise SystemExit("expected error")
except ValueError as e: assert "unsupported" in str(e)
print("PASS passphrase keys load with the passphrase and give a clear message without it; garbage is rejected clearly")
print("ALL KEYLOAD PASS")

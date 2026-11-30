#!/usr/bin/env python3
"""Sign or verify a release's SHA256SUMS with Ed25519 (the format `acr update` checks).

  sign_release.py sign   --key release-ed25519.pem SHA256SUMS      -> writes SHA256SUMS.sig (base64)
  sign_release.py verify SHA256SUMS SHA256SUMS.sig                 -> checks against app/update.py PINNED_KEYS
  sign_release.py pubkey --key release-ed25519.pem                 -> prints the base64 public key to pin

The private key never belongs in a repository. Lab: a throwaway key outside the repo. Production: docs/UPDATING.md.
"""
import argparse, base64, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives import serialization as s


def main():
    p = argparse.ArgumentParser(); p.add_argument("op", choices=["sign", "verify", "pubkey"]); p.add_argument("files", nargs="*")
    p.add_argument("--key"); a = p.parse_args()
    if a.op in ("sign", "pubkey"):
        k = s.load_pem_private_key(open(a.key, "rb").read(), None)
        if a.op == "pubkey":
            print(base64.b64encode(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode()); return 0
        sums = a.files[0]
        open(sums + ".sig", "w").write(base64.b64encode(k.sign(open(sums, "rb").read())).decode() + "\n")
        print(f"signed {sums}"); return 0
    from app.update import verify_sums
    print("verified with", verify_sums(open(a.files[0], "rb").read(), open(a.files[1], "rb").read())); return 0


if __name__ == "__main__":
    sys.exit(main())

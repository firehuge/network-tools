#!/usr/bin/env python3
"""Sign or verify a release's SHA256SUMS with Ed25519 (the format `acr update` checks).

  sign_release.py sign   --key release-ed25519.pem [--passfile f] [--append] SHA256SUMS
                                                                  -> writes SHA256SUMS.sig (base64; --append adds a line,
                                                                     used to sign with old + new key during rotation)
  sign_release.py verify SHA256SUMS SHA256SUMS.sig                 -> checks against app/update.py PINNED_KEYS
  sign_release.py pubkey --key release-ed25519.pem                 -> prints the base64 public key to pin

The private key never belongs in a repository. The PEM may be passphrase-protected: --passfile, or ACR_RELEASE_KEY_PASSFILE.
"""
import argparse, base64, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives import serialization as s


def main():
    p = argparse.ArgumentParser(); p.add_argument("op", choices=["sign", "verify", "pubkey"]); p.add_argument("files", nargs="*")
    p.add_argument("--key"); p.add_argument("--passfile", default=os.environ.get("ACR_RELEASE_KEY_PASSFILE", ""))
    p.add_argument("--append", action="store_true"); a = p.parse_args()
    if a.op in ("sign", "pubkey"):
        pw = open(a.passfile, "rb").read().strip() if a.passfile else None
        k = s.load_pem_private_key(open(a.key, "rb").read(), pw)
        if a.op == "pubkey":
            print(base64.b64encode(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode()); return 0
        sums = a.files[0]
        open(sums + ".sig", "a" if a.append else "w").write(base64.b64encode(k.sign(open(sums, "rb").read())).decode() + "\n")
        print(f"signed {sums}"); return 0
    from app.update import verify_sums
    print("verified with", verify_sums(open(a.files[0], "rb").read(), open(a.files[1], "rb").read())); return 0


if __name__ == "__main__":
    sys.exit(main())

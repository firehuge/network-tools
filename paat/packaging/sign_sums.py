#!/usr/bin/env python3
"""Release signing for the click-to-update button (shared; same file in every app tool's packaging/ folder).

  sign_sums.py keygen --key out.pem --passfile pass          new Ed25519 key (encrypted PEM); prints the public key to pin
  sign_sums.py pubkey --key k.pem [--passfile pass]          prints the base64 raw public key
  sign_sums.py sign   --key k.pem [--passfile pass] [--append] SHA256SUMS   -> SHA256SUMS.sig (base64, one line per key)
  sign_sums.py verify --pubfile packaging/keys/<tool>-release-ed25519.pub SHA256SUMS SHA256SUMS.sig

The private key and its pass file never go in a repository.
"""
import argparse
import base64
import os
import sys


def _load(path, passfile):
    from cryptography.hazmat.primitives import serialization as s
    pw = open(passfile, "rb").read().strip() if passfile else None
    return s.load_pem_private_key(open(path, "rb").read(), pw)


def _pub(k):
    from cryptography.hazmat.primitives import serialization as s
    return base64.b64encode(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode()


def _verify(sums, sig, pubs):
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, "..", "src", "panlab"), os.path.join(here, "..", "app")):
        if os.path.isfile(os.path.join(cand, "toolupdate.py")):
            sys.path.insert(0, cand)
            break
    import toolupdate
    keys = {f"pubfile:{i + 1}": base64.b64decode(p) for i, p in enumerate(pubs)}
    return toolupdate.verify_sums(sums, sig, keys)


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("op", choices=["keygen", "pubkey", "sign", "verify"])
    p.add_argument("files", nargs="*")
    p.add_argument("--key")
    p.add_argument("--passfile", default=os.environ.get("RELEASE_KEY_PASSFILE", ""))
    p.add_argument("--pubfile")
    p.add_argument("--append", action="store_true")
    a = p.parse_args(argv)
    if a.op == "keygen":
        from cryptography.hazmat.primitives import serialization as s
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        if os.path.exists(a.key):
            sys.exit(f"{a.key} exists: refusing to overwrite a signing key")
        k = Ed25519PrivateKey.generate()
        enc = s.BestAvailableEncryption(open(a.passfile, "rb").read().strip()) if a.passfile else s.NoEncryption()
        fd = os.open(a.key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(k.private_bytes(s.Encoding.PEM, s.PrivateFormat.PKCS8, enc))
        print(_pub(k))
        return 0
    if a.op == "pubkey":
        print(_pub(_load(a.key, a.passfile)))
        return 0
    if a.op == "sign":
        k = _load(a.key, a.passfile)
        sums = a.files[0]
        with open(sums + ".sig", "a" if a.append else "w") as f:
            f.write(base64.b64encode(k.sign(open(sums, "rb").read())).decode() + "\n")
        print(f"signed {sums}")
        return 0
    pubs = [l.split("#", 1)[0].strip() for l in open(a.pubfile, encoding="utf-8") if l.split("#", 1)[0].strip()]
    print("verified with", _verify(open(a.files[0], "rb").read(), open(a.files[1], "rb").read(), pubs))
    return 0


if __name__ == "__main__":
    sys.exit(main())

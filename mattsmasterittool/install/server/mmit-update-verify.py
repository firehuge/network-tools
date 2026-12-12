#!/usr/bin/python3
"""Root-owned verifier for the approved-update helper (installed to /usr/local/lib/mmit-update/, owned by root).
Uses a root-owned copy of the shared toolupdate module and the pinned MMIT release key, never code or keys the web app
(user mmit) could change. Usage: verify.py DIR VERSION  -> exit 0 only if SHA256SUMS.sig verifies against the pinned key
and mmit-src-VERSION.tar.gz matches its SHA-256 in that signed list."""
import base64, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import toolupdate as T  # noqa: E402
d, ver = sys.argv[1], sys.argv[2]
here = os.path.dirname(os.path.abspath(__file__))
keys = {}
for i, line in enumerate(open(os.path.join(here, "mmit-release-ed25519.pub"))):
    line = line.split("#", 1)[0].split()
    if line: keys[f"pinned:{i + 1}"] = base64.b64decode(line[0])
try:
    sums = open(os.path.join(d, "SHA256SUMS"), "rb").read()
    kid = T.verify_sums(sums, open(os.path.join(d, "SHA256SUMS.sig"), "rb").read(), keys)
    name = f"mmit-src-{ver}.tar.gz"; want = T.parse_sums(sums).get(name)
    if not want or T.sha256_file(os.path.join(d, name)) != want: raise T.UpdateError(f"{name}: SHA-256 does not match the signed SHA256SUMS")
except (OSError, T.UpdateError) as e:
    print(f"refused: {e}"); sys.exit(2)
print(f"verified {name} (signature {kid})")

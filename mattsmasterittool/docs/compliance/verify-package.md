# Checking an MMIT audit package offline

A recipient needs only the zip and the server's public key (\`/approvals/pubkey.pem\`). Python 3 with the \`cryptography\` package is enough:

```python
import sys, json, hashlib, base64, zipfile
from cryptography.hazmat.primitives.serialization import load_pem_public_key
z = zipfile.ZipFile(sys.argv[1]); key = load_pem_public_key(open(sys.argv[2], "rb").read())
man = z.read("manifest.json"); key.verify(base64.b64decode(z.read("manifest.sig")), man)   # raises if the signature is wrong
for f in json.loads(man)["files"]: assert hashlib.sha256(z.read(f["path"])).hexdigest() == f["sha256"], f["path"]
prev = {}
for line in z.read("evidence/custody.jsonl").decode().splitlines():
    e = json.loads(line); p = prev.get(e["artifact_id"], "0" * 64); d = json.dumps(json.loads(e["detail"] or "{}"), sort_keys=True, separators=(",", ":"))
    assert e["prev_hash"] == p and hashlib.sha256(f"{p}|{e['artifact_id']}|{e['ts']}|{e['who']}|{e['kind']}|{d}".encode()).hexdigest() == e["hash"], e; prev[e["artifact_id"]] = e["hash"]
print("package OK")
```

Run it as `python check.py package.zip pubkey.pem`. Each artifact's sidecar (`evidence/artifacts/<id>.json`) also carries its SHA-256, so you can confirm a single file by hand.

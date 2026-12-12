"""Upload size and type limits on remaining import paths."""
import os, re, sys, asyncio, httpx
from fastapi import HTTPException
from tests.isolation import require_isolated; require_isolated()
from app import security as sec

B = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8080"
pw = re.search(r"password: (\S+)", open(os.environ.get("MMIT_PWFILE") or "data/initial_admin_password.txt").read()).group(1)
ok = lambda m: print("PASS", m)
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60)
assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text

class _Huge:
    filename = "x.csv"
    async def read(self):
        return b"a" * (sec.MAX_UPLOAD_BYTES + 1)

try:
    asyncio.run(sec.read_upload_limited(_Huge(), allow_ext={".csv"}))
    raise AssertionError("expected 413")
except HTTPException as e:
    assert e.status_code == 413
ok("helper enforces size cap")

try:
    class _Exe:
        filename = "x.exe"
        async def read(self):
            return b"MZ"
    asyncio.run(sec.read_upload_limited(_Exe(), allow_ext={".csv", ".txt"}))
    raise AssertionError("expected 400")
except HTTPException as e:
    assert e.status_code == 400
ok("helper enforces type allow-list")

r = c.post("/assets/import", files={"file": ("malware.exe", b"MZ" + b"x" * 100, "application/octet-stream")})
assert r.status_code in (400, 413, 422) or "not allowed" in r.text.lower() or "File type" in r.text
ok("asset import rejects disallowed type")

r = c.post("/assets/import", files={"file": ("ok.csv", b"name,type,ip\n", "text/csv")})
assert "CSRF validation failed" not in r.text and r.status_code != 413
ok("tiny CSV import not size-blocked")

for path in ("/licenses/import", "/sbom/upload", "/ipam/dhcp/import", "/ipam/import", "/dcim/library/import"):
    r = c.post(path, files={"file": ("x.exe", b"MZ1234", "application/octet-stream")})
    if r.status_code == 404:
        print("NOTE", path, "not found")
        continue
    assert r.status_code != 200 or "not allowed" in r.text.lower() or "File type" in r.text, (path, r.status_code, r.text[:200])
    ok(f"{path} does not accept .exe")

print("UPLOAD LIMITS OK")

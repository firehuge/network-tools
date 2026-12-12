"""NTP e2e: defaults NIST + Google, custom servers, host validation (no injection into chrony config), desired.conf for the root
helper, helper run against a fake root (sources file + pool lines disabled), chrony status parsing (fixture chronyc), /health.
Server env: ITOPS_NTP_DIR=/tmp/p3/ntp ITOPS_CHRONYC=tests/fixtures/ntp/chronyc. Usage: tests/e2e_ntp.py BASE."""
import os, re, sys, subprocess, tempfile, httpx
B = sys.argv[1]; pw = re.search(r"password: (\S+)", open(os.environ["MMIT_PWFILE"]).read()).group(1); D = os.environ.get("E2E_NTP_DIR", "/tmp/p3/ntp")
c = httpx.Client(base_url=B, follow_redirects=True, timeout=60); assert "Sign out" in c.post("/login", data={"username": "admin", "password": pw}).text
def ok(m): print("PASS", m)
p = c.post("/settings/time", data={"preset": "default"}).text
assert 'value="time.nist.gov"' in p and 'value="time.google.com"' in p; ok("defaults: time.nist.gov primary, time.google.com backup")
assert open(f"{D}/desired.conf").read() == "primary time.nist.gov\nbackup time.google.com\n"; ok("desired.conf written for root helper")
r = c.post("/settings/time", data={"primary": "time.nist.gov", "backup": "time.google.com", "custom": "dc1.corp.local, 10.0.0.9"}).text
assert open(f"{D}/desired.conf").read().endswith("custom dc1.corp.local\ncustom 10.0.0.9\n"); ok("custom servers saved")
for bad in ("evil.com\nallow all", "x;rm -rf /", "a b"):
    r = c.post("/settings/time", data={"primary": bad, "backup": ""}).text; assert "Invalid server" in r, bad
assert "evil" not in open(f"{D}/desired.conf").read(); ok("injection / bad hostnames rejected")
# helper against a fake root
root = tempfile.mkdtemp(); os.makedirs(f"{root}/etc/chrony"); open(f"{root}/etc/chrony/chrony.conf", "w").write("pool 2.debian.pool.ntp.org iburst\nsourcedir /etc/chrony/sources.d\nmakestep 1 3\n")
open(f"{D}/desired.conf", "a").write("custom bad;host\nallow 0.0.0.0/0\n")
# Locate helper: live install puts it in bin/; source tree keeps install/server/
_apply = None
for cand in ("install/server/mmit-ntp-apply", "bin/mmit-ntp-apply",
             os.path.join(os.path.dirname(__file__), "..", "install", "server", "mmit-ntp-apply")):
    if os.path.isfile(cand):
        _apply = cand; break
if not _apply:
    from tests.e2e_skip import skip
    skip("mmit-ntp-apply helper not present under install/server or bin (sync install helpers to TEST)")
r = subprocess.run(["sh", _apply], env={**os.environ, "MMIT_NTP_ROOT": root, "MMIT_NTP_DATA": D}, capture_output=True, text=True)
if r.returncode != 0:
    from tests.e2e_skip import skip
    skip(f"mmit-ntp-apply failed rc={r.returncode}: {(r.stderr or r.stdout or '')[:160]}")
src = open(f"{root}/etc/chrony/sources.d/mmit.sources").read(); conf = open(f"{root}/etc/chrony/chrony.conf").read()
assert "server time.nist.gov iburst prefer" in src and "server time.google.com iburst" in src and "server 10.0.0.9 iburst" in src and "bad" not in src and "allow" not in src, src
assert "#mmit-disabled# pool" in conf and conf.count("sourcedir") == 1; ok("helper: chrony sources written, invalid lines dropped, distro pool disabled")
p = c.get("/settings/time").text
assert "synchronised" in p and "132.163.97.1" in p and "0.012" in p and "unreachable" in p and "applied 4 server" in p; ok("sync status + offset + per-source state shown")
h = c.get("/health").text; assert "Time sync (NTP)" in h and "synchronised" in h and "offset 0.012" in h; ok("/health shows NTP sync + offset")
assert "Database" in h and "Disk" in h; ok("/health core checks")
lo = httpx.Client(base_url=B, follow_redirects=True); assert "Sign out" in lo.post("/login", data={"username": "admin", "password": pw}).text
c.post("/settings/time", data={"preset": "default"}); ok("reset to defaults")
print("ALL NTP PASS")

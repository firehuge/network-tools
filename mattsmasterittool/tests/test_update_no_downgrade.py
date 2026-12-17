"""Check for updates never offers, downloads or installs an older or the same release, and warns on a private build.
Regression for the lab finding: an admin installed public 0.40.0-beta.1 over a private 0.41.0-beta.1 build from About.
Unit test, no network (fake GitHub Releases answers), own temp folders. Run: python tests/test_update_no_downgrade.py"""
import base64 as b64, hashlib, json, os, pathlib, re, shutil, subprocess, sys, tempfile
D = tempfile.mkdtemp(prefix="mmit-nodg-"); os.environ.setdefault("ITOPS_DB", D + "/itops.db"); os.environ.setdefault("MMIT_TEST_DIR", D)
for _k in ("ITOPS_POLLER", "ITOPS_SCANNER", "ITOPS_RUNNER", "ITOPS_P4"): os.environ[_k] = "0"
for _k in ("MMIT_UPDATE_DISABLED", "MMIT_UPDATE_REPO", "MMIT_UPDATE_PRERELEASE"): os.environ.pop(_k, None)
ROOT = pathlib.Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
import app.main  # noqa: F401
from app import updates as U, meta, toolupdate as T
from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
def ok(m): print("PASS", m)
CUR = meta.APP_VERSION
ud = pathlib.Path(D) / "updates"; ud.mkdir(parents=True, exist_ok=True); U.updates_dir = lambda: ud

def rel(v, pre=True):
    return {"tag_name": "mmit-v" + v, "name": "MMIT " + v, "html_url": "https://example.invalid/r/" + v, "body": "notes " + v, "prerelease": pre,
            "draft": False, "published_at": "2026-12-01T00:00:00Z",
            "assets": [{"name": n, "browser_download_url": "https://example.invalid/d/" + v + "/" + n, "url": "", "size": 1}
                       for n in ("mmit-src-" + v + ".tar.gz", "SHA256SUMS", "SHA256SUMS.sig")]}
def gh(*vers):
    body = json.dumps([rel(v) for v in vers])
    def get(url, accept=None):
        if "/releases" in url: return body
        raise AssertionError("no download expected: " + url)
    return get
major, minor = [int(x) for x in CUR.split(".")[:2]]
OLDER = f"{major}.{minor - 1}.0-beta.1"; NEWER = f"{major}.{minor + 1}.0-beta.1"

# 1. only older releases published (the lab case: public 0.40 vs private 0.41)
r = U.check(pre=True, http_get=gh(OLDER, f"{major}.{minor - 2}.0-beta.1"))
assert r["status"] == "ahead" and r["newer"] == [] and OLDER in r["message"] and "never offered" in r["message"], r
ok(f"installed {CUR}, newest published {OLDER}: status 'ahead', nothing offered")
assert r.get("private_build") and CUR in r["private_warning"] and "not a published release" in r["private_warning"]; ok("a build that is not a published release gets the private-build warning")
d = U.download_latest(pre=True, http_get=gh(OLDER)); assert d["status"] != "downloaded" and not any(ud.glob("*/mmit-src-*")); ok("download of an older release is never attempted")

# 2. same version published: up to date, no private warning
r = U.check(pre=True, http_get=gh(CUR, OLDER)); assert r["status"] == "up-to-date" and r["newer"] == [] and not r.get("private_build"), r; ok("same version published: up to date, no warning")

# 3. a newer release: offered, and older ones are not listed under newer
r = U.check(pre=True, http_get=gh(NEWER, CUR, OLDER)); assert r["status"] == "update-available" and r["latest"]["version"] == NEWER and [x["version"] for x in r["newer"]] == [NEWER], r
ok("a newer release is offered and only newer releases are listed")

# 4. even if the shared check said 'update-available' for an older release, MMIT refuses it
real = T.check
T.check = lambda spec, pre=None, http_get=None: {"status": "update-available", "latest": {"version": OLDER, "assets": {}}, "newer": [{"version": OLDER}], "message": "x"}
try:
    r = U.check(http_get=gh(OLDER)); assert r["status"] == "ahead" and r["newer"] == [], r
    d = U.download_latest(http_get=gh(OLDER)); assert d["status"] in ("refused", "ahead", "up-to-date") and d["status"] != "downloaded", d
finally:
    T.check = real
ok("defence in depth: an older 'latest' from the shared module is still refused")

# 5. install request for an older / same version is refused even with a verified package on disk
for v in (OLDER, CUR):
    (ud / v).mkdir(exist_ok=True); (ud / v / f"mmit-src-{v}.tar.gz").write_bytes(b"pkg")
    (ud / "verified.json").write_text(json.dumps({"version": v, "sha256": T.sha256_file(ud / v / f"mmit-src-{v}.tar.gz"), "key_id": "k"}))
    assert U.verified_ready() is None
    x = U.request_install(v, True, "now", None, "admin"); assert not x["ok"] and "not newer" in x["message"] and not (ud / "install-request.json").exists(), x
ok("Install refuses an older or the same version and writes no request")

# 6. root verifier version rule
W = pathlib.Path(tempfile.mkdtemp(prefix="mmit-nodg-h-")); lib = W / "lib"; lib.mkdir()
shutil.copy(ROOT / "app/toolupdate.py", lib); shutil.copy(ROOT / "install/server/mmit-update-verify.py", lib / "verify.py")
k = Ed25519PrivateKey.generate(); (lib / "mmit-release-ed25519.pub").write_text(b64.b64encode(k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)).decode() + "\n")
vo = lambda v, cur: subprocess.run([sys.executable, str(lib / "verify.py"), "--version-only", v, "--installed", cur], capture_output=True, text=True).returncode
assert vo(OLDER, CUR) == 3 and vo(CUR, CUR) == 3 and vo(NEWER, CUR) == 0 and vo(NEWER, "") == 3 and vo("0.41.0", "0.41.0-beta.1") == 0 and vo("0.41.0-beta.1", "0.41.0") == 3
ok("root verifier: older, same or unknown installed version -> refused (3); newer -> 0; semver pre-release order respected")

# 7. real root helper: a signed, valid package for an OLDER version is refused before the upgrade script runs
def helper(target, installed):
    upd = W / ("upd-" + target); upd.mkdir(); appd = W / ("app-" + target); appd.mkdir(); (appd / "VERSION").write_text(installed + "\n")
    src = W / ("mk-" + target) / f"mmit-src-{target}" / "install/server"; src.mkdir(parents=True)
    marker = W / ("ran-" + target)
    (src / "upgrade.sh").write_text(f"#!/usr/bin/env bash\ntouch '{marker}'\nexit 0\n")
    pkg = upd / target; pkg.mkdir(); tgz = pkg / f"mmit-src-{target}.tar.gz"
    subprocess.run(["tar", "-czf", str(tgz), "-C", str(W / ("mk-" + target)), f"mmit-src-{target}"], check=True)
    sums = f"{hashlib.sha256(tgz.read_bytes()).hexdigest()}  mmit-src-{target}.tar.gz\n".encode(); (pkg / "SHA256SUMS").write_bytes(sums); (pkg / "SHA256SUMS.sig").write_text(b64.b64encode(k.sign(sums)).decode())
    (upd / "install-request.json").write_text(json.dumps({"version": target, "when": 0, "requested_by": "t", "requested_at": 1}))
    p = subprocess.run(["sh", str(ROOT / "install/server/mmit-update-apply")], env={**os.environ, "MMIT_UPDATE_DATA": str(upd), "MMIT_UPDATE_LIB": str(lib), "MMIT_APP": str(appd)}, capture_output=True, text=True)
    res = json.loads((upd / "install-result.json").read_text()) if (upd / "install-result.json").exists() else {}
    prog = json.loads((upd / "install-progress.json").read_text()) if (upd / "install-progress.json").exists() else {}
    return p, res, prog, marker.exists(), (upd / "install-request.json").exists()
p, res, prog, ran, left = helper("0.40.0-beta.1", "0.41.0-beta.1")
assert p.returncode != 0 and res.get("status") == "refused" and "not newer" in res.get("message", "") and prog.get("stage") == "failed" and not ran and not left, (p.stderr, res, prog)
ok("root helper: signed 0.40.0-beta.1 over installed 0.41.0-beta.1 -> refused, upgrade never runs, request consumed")
p, res, prog, ran, left = helper("0.41.0-beta.1", "0.41.0-beta.1"); assert res.get("status") == "refused" and not ran; ok("root helper: the same version is refused too")
p, res, prog, ran, left = helper("0.42.0-beta.1", "0.41.0-beta.1"); assert p.returncode == 0 and res.get("status") == "installed" and ran, (p.stderr, res); ok("root helper: a newer signed version still installs")

# 8. upgrade.sh refuses a strict downgrade unless MMIT_ALLOW_DOWNGRADE=yes (same version allowed for reinstalls)
sh = (ROOT / "install/server/upgrade.sh").read_text()
g = sh.index("refusing to downgrade"); assert 'MMIT_ALLOW_DOWNGRADE:-no}" != "yes"' in sh and sh.index('log "from $PREV_VER') < g < sh.index("progress backing_up 45")
code = re.search(r"<<'PYV'\n(.*?)\nPYV\n", sh, re.S).group(1)
lt = lambda a, b: subprocess.run([sys.executable, "-", a, b], input=code, capture_output=True, text=True).returncode == 0
assert lt("0.40.0-beta.1", "0.41.0-beta.1") and not lt("0.41.0-beta.1", "0.41.0-beta.1") and not lt("0.42.0", "0.41.0-beta.1") and lt("0.41.0-beta.1", "0.41.0")
ok("upgrade.sh refuses an older version before the backup step; same version and newer pass; MMIT_ALLOW_DOWNGRADE=yes for a deliberate rollback")

# 9. offline --from refuses an older verified folder
real_vd = T.verify_dir
T.verify_dir = lambda spec, d, kind, **kw: {"asset": f"mmit-src-{OLDER}.tar.gz", "version": OLDER, "key_id": "k"}
try:
    assert U.main(["--from", str(W)]) == 3
finally:
    T.verify_dir = real_vd
ok("python -m app.updates --from refuses an older release (exit 3)")

# 9b. private-build warning shows whether or not "Include pre-releases" is ticked
r = U.check(pre=True, http_get=gh(OLDER)); assert r.get("private_warning") and CUR in r["private_warning"], r
ok("pre-releases included: private build gets the warning")
r = U.check(pre=False, http_get=gh(OLDER))
assert r["status"] == "no-release", r
assert r.get("private_build") and r.get("private_warning") and CUR in r["private_warning"] and "not a published release" in r["private_warning"], r
ok("pre-releases not included (status no-release): private build still gets the warning")
r = U.check(pre=False, http_get=gh(CUR)); assert r["status"] == "no-release" and not r.get("private_warning"), r
ok("pre-releases not included, installed version is a published pre-release: no private warning")

# 10. About shows the warning; button stays user-clicked only, global admin only
t = (ROOT / "app/templates/about.html").read_text(); assert "update_result.private_warning" in t and 'id="upd-private"' in t
src = (ROOT / "app/p4/siteinfo.py").read_text(); assert src.count("_is_global_admin(u)") >= 4 and "@router.post(\"/about/update-check\"" in src
assert not re.search(r"(scheduler|interval|threading\.Timer).*updates\.check", (ROOT / "app").joinpath("updates.py").read_text())
ok("About renders the private-build warning; checks stay admin-clicked only")
print("ALL UPDATE NO-DOWNGRADE PASS")

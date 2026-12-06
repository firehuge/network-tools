import base64
import hashlib
import json
import sqlite3
import types

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from app import update as U


def _key():
    k = Ed25519PrivateKey.generate()
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return k, pub


def make_release(d, ver, key, kind="deb", payload=b"pkg"):
    d.mkdir(parents=True, exist_ok=True)
    art = {"deb": f"auto-certificate-renewal_{ver}-1_all.deb", "rpm": f"auto-certificate-renewal-{ver}-1.noarch.rpm",
           "source": f"acr-src-{ver}.tar.gz"}[kind]
    (d / art).write_bytes(payload + ver.encode())
    (d / "release.json").write_text(json.dumps({"name": "auto-certificate-renewal", "version": ver}))
    sums = "".join(f"{hashlib.sha256((d / n).read_bytes()).hexdigest()}  {n}\n" for n in sorted([art, "release.json"]))
    (d / "SHA256SUMS").write_text(sums)
    (d / "SHA256SUMS.sig").write_text(base64.b64encode(key.sign(sums.encode())).decode())
    return d / art


class FakeRun:
    def __init__(self, fail_on=None):
        self.calls, self.fail_on = [], fail_on

    def __call__(self, cmd, **kw):
        self.calls.append(cmd)
        bad = self.fail_on and any(self.fail_on in str(c) for c in cmd)
        return types.SimpleNamespace(returncode=1 if bad else 0, stdout="", stderr="boom" if bad else "")


def _cfg(tmp_path):
    data = tmp_path / "data"; data.mkdir()
    c = sqlite3.connect(data / "acr.db"); c.execute("CREATE TABLE t(v)"); c.execute("INSERT INTO t VALUES ('before')"); c.commit(); c.close()
    (data / "master.key").write_bytes(b"k" * 32)
    return types.SimpleNamespace(data_dir=data, db_path=data / "acr.db")


def test_semver_order():
    assert U.newer("0.3.0", "0.3.0-beta.2") and U.newer("0.3.0-beta.10", "0.3.0-beta.2")
    assert U.newer("acr-v1.0.0", "0.9.9") and not U.newer("0.3.0", "0.3.0")
    assert U.is_prerelease("0.3.0-beta.1") and not U.is_prerelease("0.3.0")
    with pytest.raises(U.UpdateError):
        U.parse_version("latest")


def test_pinned_key_is_valid_and_wrong_key_refused():
    for v in U.PINNED_KEYS.values():
        assert len(base64.b64decode(v)) == 32
    k, pub = _key()
    sums = b"0" * 64 + b"  x\n"
    sig = base64.b64encode(k.sign(sums))
    assert U.verify_sums(sums, sig, {"t": pub}) == "t"
    other = _key()[1]
    with pytest.raises(U.UpdateError, match="does not verify"):
        U.verify_sums(sums, sig, {"o": other})
    with pytest.raises(U.UpdateError, match="does not verify"):
        U.verify_sums(sums + b"extra", sig, {"t": pub})   # SHA256SUMS edited after signing


def test_pubkeys_file_override(tmp_path, monkeypatch):
    k, pub = _key()
    f = tmp_path / "keys"; f.write_text("# site key\n" + base64.b64encode(pub).decode() + "\n")
    monkeypatch.setenv("ACR_UPDATE_PUBKEYS_FILE", str(f))
    sums = b"a" * 64 + b"  y\n"
    assert U.verify_sums(sums, base64.b64encode(k.sign(sums))).startswith("file:")


def test_offline_verify_ok_and_tampered(tmp_path):
    k, pub = _key()
    art = make_release(tmp_path / "rel", "0.4.0", k)
    up = U.Updater(None, "deb", log=lambda m: None, keys={"t": pub})
    f = up.verify_dir(tmp_path / "rel")
    assert f.version == "0.4.0" and f.artifact == art
    art.write_bytes(b"evil")
    with pytest.raises(U.UpdateError, match="does not match"):
        up.verify_dir(tmp_path / "rel")


def test_offline_unsigned_dir_refused(tmp_path):
    k, pub = _key()
    make_release(tmp_path / "rel", "0.4.0", k)
    (tmp_path / "rel" / "SHA256SUMS.sig").unlink()
    with pytest.raises(U.UpdateError, match="no SHA256SUMS.sig"):
        U.Updater(None, "deb", log=lambda m: None, keys={"t": pub}).verify_dir(tmp_path / "rel")


def test_apply_success_backs_up_installs_migrates(tmp_path):
    k, pub = _key()
    cfg = _cfg(tmp_path)
    run = FakeRun()
    up = U.Updater(cfg, "deb", log=lambda m: None, run=run, health=lambda v: v == "0.4.0", keys={"t": pub}, sleep=lambda s: None)
    new = up.verify_dir(make_release(tmp_path / "new", "0.4.0", k).parent)
    r = up.apply(new, "0.3.0", None, tmp_path / "work")
    assert r["status"] == "updated" and r["steps"] == ["installed", "migrated", "restarted"]
    assert run.calls[0][:3] == ["apt-get", "install", "-y"] and run.calls[0][-1].endswith("_all.deb")
    assert any("migrate" in c for c in run.calls[1])
    snap = tmp_path / "work" / "backup"
    assert (snap / "acr.db").exists() and (snap / "master.key").read_bytes() == b"k" * 32
    assert oct((snap / "acr.db").stat().st_mode)[-3:] == "600" and oct(snap.stat().st_mode)[-3:] == "700"


def test_failed_health_rolls_back_code_and_db(tmp_path):
    k, pub = _key()
    cfg = _cfg(tmp_path)
    run = FakeRun()
    up = U.Updater(cfg, "rpm", log=lambda m: None, run=run, keys={"t": pub}, sleep=lambda s: None)
    new = up.verify_dir(make_release(tmp_path / "new", "0.4.0", k, "rpm").parent)
    old = up.verify_dir(make_release(tmp_path / "old", "0.3.0", k, "rpm").parent)

    def migrate_breaks_db():  # the new version's migration changed the DB, then the new code never came up healthy
        c = sqlite3.connect(cfg.db_path); c.execute("UPDATE t SET v='after'"); c.commit(); c.close()
    up.migrate = migrate_breaks_db
    up.health = lambda v: v == "0.3.0"          # only the old version answers
    r = up.apply(new, "0.3.0", old, tmp_path / "work", health_timeout=0)
    assert r["status"] == "rolled back" and "health check failed" in r["error"]
    installs = [c for c in run.calls if c[:2] == ["dnf", "install"]]
    assert installs[0][-1].endswith("0.4.0-1.noarch.rpm") and installs[1][-1].endswith("0.3.0-1.noarch.rpm")
    assert sqlite3.connect(cfg.db_path).execute("SELECT v FROM t").fetchone()[0] == "before"


def test_failed_install_without_rollback_package_is_reported(tmp_path):
    k, pub = _key()
    cfg = _cfg(tmp_path)
    up = U.Updater(cfg, "deb", log=lambda m: None, run=FakeRun(fail_on="apt-get"), keys={"t": pub}, sleep=lambda s: None)
    new = up.verify_dir(make_release(tmp_path / "new", "0.4.0", k).parent)
    r = up.apply(new, "0.3.0", None, tmp_path / "work", health_timeout=0)
    assert r["status"] == "rollback incomplete" and "install .deb failed" in r["error"]
    assert any("NOT reinstalled" in s for s in r["rollback"]["steps"])


def test_refuses_downgrade_and_container(tmp_path):
    k, pub = _key()
    cfg = _cfg(tmp_path)
    up = U.Updater(cfg, "deb", log=lambda m: None, run=FakeRun(), keys={"t": pub})
    new = up.verify_dir(make_release(tmp_path / "new", "0.2.0", k).parent)
    with pytest.raises(U.UpdateError, match="not newer"):
        up.apply(new, "0.3.0", None, tmp_path / "w")
    up.kind = "container"
    with pytest.raises(U.UpdateError, match="image tag"):
        up.apply(new, "0.1.0", None, tmp_path / "w")


def _gh(releases):
    def get(url, accept=None):
        assert url.startswith("https://api.github.com/repos/")
        return json.dumps(releases).encode()
    return get


REL = [{"tag_name": "acr-v0.3.0-beta.2", "html_url": "u2", "assets": []},
       {"tag_name": "acr-v0.2.0", "html_url": "u0", "assets": []},
       {"tag_name": "acr-v0.4.0", "html_url": "u4", "draft": True, "assets": []},
       {"tag_name": "paat-v9.0.0", "html_url": "x", "assets": []}]


def test_release_selection(monkeypatch):
    rels = U.list_releases("o/r", http_get=_gh(REL))
    assert [r["version"] for r in rels] == ["0.3.0-beta.2", "0.2.0"]       # drafts and other tools' tags ignored
    assert U.latest(rels, "0.3.0-beta.1")["version"] == "0.3.0-beta.2"      # beta users get betas
    assert U.latest(rels, "0.1.0")["version"] == "0.2.0"                    # stable users do not
    assert U.latest(rels, "0.1.0", pin="0.2.0")["url"] == "u0"
    with pytest.raises(U.UpdateError):
        U.latest(rels, "0.1.0", pin="9.9.9")


def test_no_background_check_left():
    """The old daily notice is gone: nothing in ACR reaches GitHub unless a person clicks or runs acr update."""
    from pathlib import Path
    root = Path(__file__).resolve().parents[1] / "app"
    src = "".join(p.read_text() for p in root.rglob("*.py"))
    assert "check_for_notice" not in src and "ACR_UPDATE_CHECK" not in src and "acr-update-check" not in src


def test_msi_verify_runs_authenticode(tmp_path, monkeypatch):
    k, pub = _key()
    d = tmp_path / "rel"; d.mkdir()
    art = d / "auto-certificate-renewal-9.0.0-x64.msi"; art.write_bytes(b"msi")
    (d / "release.json").write_text(json.dumps({"name": "auto-certificate-renewal", "version": "9.0.0"}))
    sums = "".join(f"{hashlib.sha256((d / n).read_bytes()).hexdigest()}  {n}\n" for n in sorted([art.name, "release.json"]))
    (d / "SHA256SUMS").write_text(sums); (d / "SHA256SUMS.sig").write_text(base64.b64encode(k.sign(sums.encode())).decode())
    seen = []
    def fake(spec, path, run=None, is_windows=None):
        seen.append(path.name)
        raise U.UpdateError("Authenticode check failed (HashMismatch): refusing to install")
    monkeypatch.setattr(U.T, "authenticode_check", fake)
    up = U.Updater(types.SimpleNamespace(data_dir=tmp_path), "msi", keys={"t": pub}, log=lambda *_: None)
    with pytest.raises(U.UpdateError, match="Authenticode"):
        up.verify_dir(d)
    assert seen == [art.name]


def test_cli_offline_message(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ACR_DATA_DIR", str(tmp_path / "d"))
    def refuse(self, req, timeout=None):
        raise U.T.urllib.error.URLError(OSError(101, "Network is unreachable"))
    monkeypatch.setattr(U.T.urllib.request.OpenerDirector, "open", refuse)
    from app import cli
    assert cli.main(["update", "--check-only", "--kind", "deb"]) == 2
    out = capsys.readouterr().out
    assert "offline or air-gapped" in out and "network-tools" in out


def test_cli_check_only_offline(tmp_path, monkeypatch):
    k, pub = _key()
    make_release(tmp_path / "rel", "99.0.0", k)
    kf = tmp_path / "keys"; kf.write_text(base64.b64encode(pub).decode())
    monkeypatch.setenv("ACR_UPDATE_PUBKEYS_FILE", str(kf))
    monkeypatch.setenv("ACR_DATA_DIR", str(tmp_path / "d"))
    from app import cli
    assert cli.main(["update", "--check-only", "--kind", "deb", "--from", str(tmp_path / "rel")]) == 10
    (tmp_path / "rel" / "SHA256SUMS.sig").write_text(base64.b64encode(b"x" * 64).decode())
    assert cli.main(["update", "--check-only", "--kind", "deb", "--from", str(tmp_path / "rel")]) == 2


def test_production_key_pinned_and_lab_key_revoked(tmp_path, monkeypatch):
    from pathlib import Path
    shipped = (Path(__file__).resolve().parents[1] / "packaging/keys/acr-release-ed25519.pub").read_text().strip()
    assert shipped in U.PINNED_KEYS.values()                       # the documented public key is the one acr update trusts
    lab = U.REVOKED_KEYS["acr-release-2026-lab"]
    assert lab not in U.PINNED_KEYS.values()
    f = tmp_path / "keys"; f.write_text(lab + "\n")                  # even an admin key file cannot bring a revoked key back
    monkeypatch.setenv("ACR_UPDATE_PUBKEYS_FILE", str(f))
    assert base64.b64decode(lab) not in U.trusted_keys().values()


def test_rotation_overlap_two_signatures(tmp_path):
    old, old_pub = _key(); new, new_pub = _key()
    sums = b"c" * 64 + b"  z\n"
    sig = base64.b64encode(new.sign(sums)) + b"\n" + base64.b64encode(old.sign(sums)) + b"\n"
    assert U.verify_sums(sums, sig, {"old": old_pub}) == "old"     # installs that only know the old key
    assert U.verify_sums(sums, sig, {"new": new_pub}) == "new"     # installs that already pinned the new key
    with pytest.raises(U.UpdateError, match="does not verify"):
        U.verify_sums(sums, sig, {"x": _key()[1]})
    with pytest.raises(U.UpdateError, match="empty"):
        U.verify_sums(sums, b"\n", {"old": old_pub})


def test_sign_release_cli_passphrase_and_append(tmp_path):
    import subprocess, sys
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    k, pub = _key()
    (tmp_path / "pass").write_text("test-only-pass\n")
    (tmp_path / "k.pem").write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.BestAvailableEncryption(b"test-only-pass")))
    sums = tmp_path / "SHA256SUMS"; sums.write_bytes(b"d" * 64 + b"  w\n")
    cli = [sys.executable, str(root / "packaging/sign_release.py"), "sign", "--key", str(tmp_path / "k.pem"), "--passfile", str(tmp_path / "pass")]
    subprocess.run(cli + [str(sums)], check=True, capture_output=True)
    subprocess.run(cli + ["--append", str(sums)], check=True, capture_output=True)
    sig = (tmp_path / "SHA256SUMS.sig").read_bytes()
    assert len(sig.split()) == 2 and U.verify_sums(sums.read_bytes(), sig, {"t": pub}) == "t"


def test_cli_update_without_terminal_asks_for_yes(tmp_path, monkeypatch, capsys):
    """No TTY (service, CI, remote shell): no traceback, a clear hint to re-run with --yes, nothing applied."""
    import io, os
    k, pub = _key()
    make_release(tmp_path / "rel", "99.0.0", k)
    kf = tmp_path / "keys"; kf.write_text(base64.b64encode(pub).decode())
    monkeypatch.setenv("ACR_UPDATE_PUBKEYS_FILE", str(kf))
    monkeypatch.setenv("ACR_DATA_DIR", str(tmp_path / "d"))
    monkeypatch.setattr(os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    applied = []
    monkeypatch.setattr(U.Updater, "apply", lambda *a, **kw: applied.append(1), raising=False)
    from app import cli
    rc = cli.main(["update", "--kind", "deb", "--from", str(tmp_path / "rel"), "--force"])
    out = capsys.readouterr().out
    assert rc == 2 and "--yes" in out and "Traceback" not in out and not applied

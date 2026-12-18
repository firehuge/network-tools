"""B-88: Release archive hygiene and public-tree parity gate."""
import io
import os
import pathlib
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import check_release_archives as CRA  # noqa: E402

VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()


def _make_tar_gz(path: pathlib.Path, prefix: str, files: dict[str, bytes]) -> None:
    with tarfile.open(path, "w:gz") as tf:
        for rel, data in sorted(files.items()):
            info = tarfile.TarInfo(name=f"{prefix}/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))


def _make_zip(path: pathlib.Path, prefix: str, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel, data in sorted(files.items()):
            zf.writestr(f"{prefix}/{rel}", data)


def _base_files(version: str = VERSION, channel: str = "Public Beta") -> dict[str, bytes]:
    return {
        "VERSION": (version + "\n").encode(),
        "README.md": f"# MMIT {version}\n".encode(),
        "CHANGELOG.md": f"## {version}\n".encode(),
        "LICENSE": b"MIT\n",
        "NOTICE": b"NOTICE\n",
        "THIRD_PARTY_LICENSES": b"NONE\n",
        "SECURITY.md": b"# Security\n",
        "app/meta.py": f'APP_VERSION = "{version}"\nRELEASE_CHANNEL = "{channel}"\n'.encode(),
        "docs/UPGRADING.md": b"# Upgrading\n",
        "scripts/sign_sums.py": b"# signer\n",
        "data/DEPLOYED_COMMIT": b"abc1234\n",
        "data/BUILD_DATE": b"2026-12-18\n",
    }


def _write_tree(root: pathlib.Path, files: dict[str, bytes]) -> None:
    for rel, data in files.items():
        if rel.startswith("data/"):
            continue
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)


def test_archive_checker_unit_cases():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mmit-b88-unit-", dir=os.environ.get("TMPDIR")))
    try:
        pub = tmp / "public-tree"
        base = _base_files()
        _write_tree(pub, base)

        out = tmp / "clean"
        out.mkdir()
        _make_tar_gz(out / f"mattsmasterittool-{VERSION}.tar.gz", f"mattsmasterittool-{VERSION}", base)
        _make_zip(out / f"mattsmasterittool-{VERSION}.zip", f"mattsmasterittool-{VERSION}", base)
        src_files = {k: v for k, v in base.items() if not k.startswith("scripts/")}
        _make_tar_gz(out / f"mmit-src-{VERSION}.tar.gz", f"mmit-src-{VERSION}", src_files)

        assert CRA.main([str(out), "--version", VERSION, "--public-tree", str(pub)]) == 0

        # 1. Handoff leak caught
        bad1 = dict(base, **{"docs/handoff/INTERNAL.md": b"secret note\n"})
        arc1 = tmp / "bad-handoff.tar.gz"
        _make_tar_gz(arc1, f"mattsmasterittool-{VERSION}", bad1)
        f1 = CRA.check_archive(arc1, VERSION)
        assert any("handoff" in x for x in f1), f1

        # 2. Private-only script leak caught
        bad2 = dict(base, **{"scripts/public_tree_check.py": b"# private\n"})
        arc2 = tmp / "bad-private.zip"
        _make_zip(arc2, f"mattsmasterittool-{VERSION}", bad2)
        f2 = CRA.check_archive(arc2, VERSION)
        assert any("private-only" in x for x in f2), f2

        # 3. Held-back iosxe connector caught
        bad3 = dict(base, **{"app/p4/iosxe.py": b"# held\n"})
        arc3 = tmp / "bad-iosxe.tar.gz"
        _make_tar_gz(arc3, f"mattsmasterittool-{VERSION}", bad3)
        f3 = CRA.check_archive(arc3, VERSION)
        assert any("held-back" in x for x in f3), f3

        # 4. Private build RELEASE_CHANNEL caught
        bad4 = _base_files(channel="Private build")
        arc4 = tmp / "bad-channel.tar.gz"
        _make_tar_gz(arc4, f"mattsmasterittool-{VERSION}", bad4)
        f4 = CRA.check_archive(arc4, VERSION)
        assert any("RELEASE_CHANNEL" in x for x in f4), f4
        assert CRA.check_archive(arc4, VERSION, allow_private_channel=True) == []

        # 5. Content drift against public tree caught
        bad5 = dict(base, **{"README.md": b"# Drifted\n"})
        arc5 = tmp / "bad-drift.tar.gz"
        _make_tar_gz(arc5, f"mattsmasterittool-{VERSION}", bad5)
        f5 = CRA.check_archive(arc5, VERSION, public_tree=pub)
        assert any("content differs" in x for x in f5), f5

        # 6. Extra file not in public tree caught
        bad6 = dict(base, **{"app/unlisted_extra.py": b"x = 1\n"})
        arc6 = tmp / "bad-extra.zip"
        _make_zip(arc6, f"mattsmasterittool-{VERSION}", bad6)
        f6 = CRA.check_archive(arc6, VERSION, public_tree=pub)
        assert any("extra file" in x for x in f6), f6
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_build_beta_release_strips_private_files_and_verifies_parity():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="mmit-b88-e2e-", dir=os.environ.get("TMPDIR")))
    try:
        # Mode A: build directly from private repo HEAD (auto-strips held-back/handoff/private-only + sets Public Beta)
        out_a = tmp / "out-head"
        env_a = dict(
            os.environ,
            MMIT_OUT_DIR=str(out_a),
            MMIT_SKIP_DOC_VERSION_CHECK="1",
            MMIT_ALLOW_DIRTY="1",
            MMIT_OFFLINE="1",
            TMPDIR=str(tmp),
        )
        r_a = subprocess.run(
            ["bash", str(ROOT / "scripts" / "build_beta_release.sh")],
            cwd=str(ROOT),
            env=env_a,
            capture_output=True,
            text=True,
        )
        assert r_a.returncode == 0, f"build_beta_release.sh (HEAD) failed:\n{r_a.stdout}\n{r_a.stderr}"
        assert "release archive check: PASS" in r_a.stdout

        for arc_name in (f"mattsmasterittool-{VERSION}.tar.gz", f"mattsmasterittool-{VERSION}.zip"):
            members = CRA.read_archive_members(out_a / arc_name)
            assert not any(m.startswith("docs/handoff/") for m in members), f"{arc_name} leaked docs/handoff"
            assert "scripts/public_tree_check.py" not in members, f"{arc_name} leaked public_tree_check.py"
            assert "app/p4/iosxe.py" not in members, f"{arc_name} leaked iosxe.py"
            assert 'RELEASE_CHANNEL = "Public Beta"' in members["app/meta.py"].decode("utf-8")

        # Mode B: build from an explicit MMIT_PUBLIC_TREE and verify exact SHA-256 parity
        staged_pub = tmp / "staged-public"
        staged_pub.mkdir()
        with tarfile.open(out_a / f"mattsmasterittool-{VERSION}.tar.gz", "r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                rel = CRA._strip_prefix(m.name)
                if not rel or rel.startswith("data/"):
                    continue
                dest = staged_pub / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(tf.extractfile(m).read())

        out_b = tmp / "out-public-tree"
        env_b = dict(env_a, MMIT_OUT_DIR=str(out_b), MMIT_PUBLIC_TREE=str(staged_pub))
        r_b = subprocess.run(
            ["bash", str(ROOT / "scripts" / "build_beta_release.sh")],
            cwd=str(ROOT),
            env=env_b,
            capture_output=True,
            text=True,
        )
        assert r_b.returncode == 0, f"build_beta_release.sh (MMIT_PUBLIC_TREE) failed:\n{r_b.stdout}\n{r_b.stderr}"
        assert "parity verified against" in r_b.stdout
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    test_archive_checker_unit_cases()
    test_build_beta_release_strips_private_files_and_verifies_parity()
    print("PASS test_b88_release_archive_hygiene")

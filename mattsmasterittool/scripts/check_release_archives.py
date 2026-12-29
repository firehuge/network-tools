#!/usr/bin/env python3
"""Verify MMIT release archives (.tar.gz and .zip) are clean and match the public git tree.

Checks every .tar.gz and .zip in the given output directory:
  1. No held-back, private-only, handoff, VCS, or Python cache files are present.
  2. app/meta.py sets APP_VERSION == --version and RELEASE_CHANNEL == "Public Beta"
     (unless --allow-private-channel is passed).
  3. data/DEPLOYED_COMMIT and data/BUILD_DATE exist.
  4. When --public-tree PATH is supplied, every archived file (other than the two generated
     data/DEPLOYED_COMMIT and data/BUILD_DATE stamps) matches PATH in both file set and SHA-256
     for the archive's included top-level roots.

Exit 0 = clean, 1 = findings, 2 = bad arguments.
"""
import argparse
import fnmatch
import hashlib
import pathlib
import re
import sys
import tarfile
import zipfile

FORBIDDEN_GLOBS = (
    ("handoff", "docs/handoff/*"),
    ("handoff", "handoff/*"),
    ("private-only", "scripts/public_tree_check.py"),
    ("private-only", "tests/test_public_tree_check.py"),
    ("held-back", "app/p4/iosxe.py"),
    ("held-back", "tests/test_iosxe*.py"),
    ("held-back", "tests/fixtures/iosxe/*"),
    ("held-back", "tests/test_pfsense_ipsec_status.py"),
    ("held-back", "tests/e2e_pfsense_ipsec.py"),
    ("held-back", "deploy/loadbalancer/*"),
    ("held-back", "tests/test_v4010_load_balancer_haproxy.py"),
    ("held-back", "scripts/seed_full_demo.py"),
    ("vcs-or-cache", ".git/*"),
    ("vcs-or-cache", "*/__pycache__/*"),
    ("vcs-or-cache", "__pycache__/*"),
    ("vcs-or-cache", "*.pyc"),
    ("vcs-or-cache", "*.pyo"),
)

BETA_ROOTS = (
    "app", "agent", "ansible", "install", "deploy", "docs", "scripts",
    "LICENSE", "NOTICE", "THIRD_PARTY_LICENSES", "SECURITY.md",
    "VERSION", "README.md", "CHANGELOG.md",
)

SRC_ROOTS = (
    "app", "agent", "install", "deploy", "ansible",
    "LICENSE", "NOTICE", "THIRD_PARTY_LICENSES", "SECURITY.md",
    "VERSION", "README.md", "CHANGELOG.md", "docs/UPGRADING.md",
)

GENERATED_STAMPS = frozenset(("data/DEPLOYED_COMMIT", "data/BUILD_DATE"))
APP_VERSION_RE = re.compile(r'^APP_VERSION\s*=\s*"([^"]+)"', re.M)
CHANNEL_RE = re.compile(r'^RELEASE_CHANNEL\s*=\s*"([^"]+)"', re.M)


def _strip_prefix(name: str) -> str:
    clean = name.lstrip("./")
    parts = clean.split("/", 1)
    return parts[1] if len(parts) == 2 else ""


def read_archive_members(archive_path: pathlib.Path) -> dict[str, bytes]:
    members: dict[str, bytes] = {}
    name = archive_path.name
    if name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive_path, "r:gz") as tf:
            for m in tf.getmembers():
                if not m.isfile():
                    continue
                rel = _strip_prefix(m.name)
                if not rel:
                    continue
                fh = tf.extractfile(m)
                members[rel] = fh.read() if fh is not None else b""
    elif name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                rel = _strip_prefix(info.filename)
                if not rel:
                    continue
                members[rel] = zf.read(info.filename)
    else:
        raise ValueError(f"unsupported archive format: {archive_path}")
    return members


def _is_forbidden(rel: str) -> str | None:
    for cat, pat in FORBIDDEN_GLOBS:
        if fnmatch.fnmatch(rel, pat):
            return f"{cat}: {rel}"
    return None


def _collect_public_files(public_tree: pathlib.Path, roots: tuple[str, ...]) -> dict[str, str]:
    expected: dict[str, str] = {}
    for entry in roots:
        target = public_tree / entry
        if not target.exists():
            continue
        if target.is_file():
            rel = target.relative_to(public_tree).as_posix()
            if _is_forbidden(rel) is None:
                expected[rel] = hashlib.sha256(target.read_bytes()).hexdigest()
        else:
            for p in sorted(target.rglob("*")):
                if not p.is_file():
                    continue
                rel = p.relative_to(public_tree).as_posix()
                if _is_forbidden(rel) is not None:
                    continue
                expected[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return expected


def check_archive(
    archive_path: pathlib.Path,
    version: str,
    public_tree: pathlib.Path | None = None,
    allow_private_channel: bool = False,
) -> list[str]:
    findings: list[str] = []
    members = read_archive_members(archive_path)
    if not members:
        return [f"{archive_path.name}: archive is empty"]

    for rel in sorted(members):
        hit = _is_forbidden(rel)
        if hit:
            findings.append(f"{archive_path.name}: forbidden member ({hit})")

    for stamp in sorted(GENERATED_STAMPS):
        if stamp not in members or not members[stamp].strip():
            findings.append(f"{archive_path.name}: missing or empty {stamp}")

    meta_bytes = members.get("app/meta.py")
    if meta_bytes is None:
        findings.append(f"{archive_path.name}: missing app/meta.py")
    else:
        meta_text = meta_bytes.decode("utf-8", "replace")
        mv = APP_VERSION_RE.search(meta_text)
        if not mv or mv.group(1) != version:
            got = mv.group(1) if mv else "<missing>"
            findings.append(f"{archive_path.name}: app/meta.py APP_VERSION={got!r}, expected {version!r}")
        mc = CHANNEL_RE.search(meta_text)
        got_ch = mc.group(1) if mc else "<missing>"
        if not allow_private_channel and got_ch != "Public Beta":
            findings.append(f"{archive_path.name}: app/meta.py RELEASE_CHANNEL={got_ch!r}, expected 'Public Beta'")

    if public_tree is not None:
        roots = SRC_ROOTS if archive_path.name.startswith("mmit-src-") else BETA_ROOTS
        expected = _collect_public_files(public_tree, roots)
        actual = {
            rel: hashlib.sha256(data).hexdigest()
            for rel, data in members.items()
            if rel not in GENERATED_STAMPS
        }
        extra = sorted(set(actual) - set(expected))
        missing = sorted(set(expected) - set(actual))
        mismatched = sorted(
            rel for rel in (set(actual) & set(expected))
            if actual[rel] != expected[rel]
        )
        for rel in extra:
            findings.append(f"{archive_path.name}: extra file not in public tree: {rel}")
        for rel in missing:
            findings.append(f"{archive_path.name}: missing file from public tree: {rel}")
        for rel in mismatched:
            findings.append(f"{archive_path.name}: content differs from public tree: {rel}")

    return findings


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="Verify MMIT release archives match the scrubbed public tree.")
    ap.add_argument("out_dir", help="Release output directory containing .tar.gz / .zip archives")
    ap.add_argument("--version", required=True, help="Expected MMIT version string (e.g. 0.47.0-beta.1)")
    ap.add_argument("--public-tree", help="Optional path to scrubbed public tree for exact parity check")
    ap.add_argument("--allow-private-channel", action="store_true", help="Allow RELEASE_CHANNEL='Private build'")
    args = ap.parse_args(argv)

    out_dir = pathlib.Path(args.out_dir)
    if not out_dir.is_dir():
        print(f"error: not a directory: {out_dir}", file=sys.stderr)
        return 2
    public_tree = pathlib.Path(args.public_tree) if args.public_tree else None
    if public_tree is not None and not public_tree.is_dir():
        print(f"error: --public-tree is not a directory: {public_tree}", file=sys.stderr)
        return 2

    archives = sorted(
        p for p in out_dir.iterdir()
        if p.is_file() and p.name.endswith((".tar.gz", ".tgz", ".zip"))
    )
    if not archives:
        print(f"error: no .tar.gz or .zip archives found in {out_dir}", file=sys.stderr)
        return 2

    all_findings: list[str] = []
    for arc in archives:
        all_findings.extend(
            check_archive(
                arc,
                version=args.version,
                public_tree=public_tree,
                allow_private_channel=args.allow_private_channel,
            )
        )

    if all_findings:
        for f in all_findings:
            print("FAIL:", f, file=sys.stderr)
        print(f"release archive check: {len(all_findings)} finding(s) across {len(archives)} archive(s)", file=sys.stderr)
        return 1

    mode = f"parity verified against {public_tree}" if public_tree else "hygiene verified"
    print(f"release archive check: PASS ({len(archives)} archive(s), {mode})")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

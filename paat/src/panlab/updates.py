# SPDX-License-Identifier: Apache-2.0
"""PAAT "Check for updates" (GUI button and `paat update`). Built on the shared panlab.toolupdate module.

Only runs when an admin clicks the button or runs the command: no background checks, no telemetry. Releases are the
`paat-v*` tags in https://github.com/firehuge/network-tools. Every download is checked against the Ed25519-signed
SHA256SUMS (key pinned below) and, for MSIs on Windows, Authenticode with the pinned PAAT release certificate.
The web service runs unprivileged, so the GUI downloads and verifies; installing is an administrator step
(`paat update --install`), which re-verifies a private copy before it touches anything.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from panlab import __version__, toolupdate as T

LATEST_URL = "https://github.com/firehuge/network-tools/tree/main/paat"
PINNED_KEYS = {"paat-release-2026-1": "6x2dsx9mKPONYZLsbJPvZRuJLSExiEt8McTEcK20IGw="}
REVOKED_KEYS: dict[str, str] = {}
# CN=PAAT release signing (self-signed), O=network-tools; valid to 2029-12-05 (packaging/keys/paat-release-codesign.crt)
CODESIGN_SHA256 = ("EDE841373E4731EA28A70EAC4D9E87FF39D46754F1794638A71AF1CA1E228A6D",)
SETUP_PS1 = r"C:\Program Files\PAAT Setup\deploy\windows\install.ps1"


def spec() -> T.ToolSpec:
    return T.ToolSpec(
        name="paat", display="PAAT", tag_prefix="paat-v", current=__version__, env="PAAT", latest_url=LATEST_URL,
        cli="paat update",
        assets={"msi": r"paat-[0-9][0-9A-Za-z.+-]*-x64\.msi",
                "msi-offline": r"paat-[0-9][0-9A-Za-z.+-]*-x64-offline-py[0-9.]+\.msi",
                "source": r"paat-src-[0-9][0-9A-Za-z.+-]*\.tar\.gz",
                "container": r"paat-src-[0-9][0-9A-Za-z.+-]*\.tar\.gz"},
        pinned_keys=PINNED_KEYS, revoked_keys=REVOKED_KEYS, codesign_sha256=CODESIGN_SHA256,
        steps={
            "msi": ['paat update --install --from "{dir}"   (elevated; re-verifies, then runs the two steps below for you)',
                    'msiexec /i "{path}" /qn /norestart',
                    "& '" + SETUP_PS1 + "'   (upgrades in place; keeps config, users and data)"],
            "msi-offline": ['paat update --install --kind msi-offline --from "{dir}"   (elevated)',
                            'msiexec /i "{path}" /qn /norestart', "& '" + SETUP_PS1 + "'"],
            "source": ['sudo paat update --install --from "{dir}"   (re-verifies, unpacks, runs install.sh)',
                       'or by hand: tar -xzf "{path}" -C /tmp && cd /tmp/paat-src-{version} && sudo ./install.sh'],
            "container": ['On the Docker/Podman host: tar -xzf "{path}" && cd paat-src-{version}',
                          "docker compose up -d --build   (data stays in the named volumes)"],
        })


def detect_kind() -> str:
    forced = os.environ.get("PAAT_INSTALL_KIND", "")
    if forced:
        return forced
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv") or os.environ.get("container"):
        return "container"
    if os.name == "nt":
        return "msi-offline" if os.environ.get("PAAT_OFFLINE_WHEELS") else "msi"
    return "source"


def updates_dir() -> Path:
    base = os.environ.get("PANLAB_DATA_DIR") or str(Path(tempfile.gettempdir()) / "paat-data")
    return Path(base) / "_updates"


def check(pre=None, http_get=None) -> dict:
    r = T.check(spec(), pre=pre, http_get=http_get)
    r["kind"] = detect_kind()
    return r


def download_latest(pre=None, kind=None, http_get=None, run=subprocess.run) -> dict:
    """Check, then download + verify the newest release for this install kind. Never raises."""
    s = spec()
    r = check(pre=pre, http_get=http_get)
    kind = kind or r["kind"]
    if r["status"] != "update-available":
        return r
    rel = r["latest"]
    try:
        v = T.download(s, rel, kind, updates_dir() / rel["version"], http_get=http_get, run=run)
    except T.UpdateError as e:
        return {**r, "status": "refused", "message": f"Download refused: {e}"}
    return {**r, "status": "downloaded", "verified": v,
            "message": f"PAAT {rel['version']} downloaded and verified (signature {v['key_id']}, SHA-256 match). "
                       "An administrator installs it with the steps below."}


# ---------- install (administrator, CLI only) ----------
def _is_admin() -> bool:
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _private_copy(src: Path) -> Path:
    """Copy the verified files somewhere only this (admin) user can write, so the unprivileged service cannot swap them."""
    dst = Path(tempfile.mkdtemp(prefix="paat-update-"))
    for name in os.listdir(src):
        p = src / name
        if p.is_file() and not name.endswith(".part"):
            shutil.copy2(p, dst / name)
    return dst


UPDATE_TASK = "PAAT update"


def _launch_task(ps1: Path, run=subprocess.run) -> None:
    """Run ps1 once, now, as SYSTEM in a scheduled task (outlives this process and any remote session)."""
    tr = f'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "{ps1}"'
    for args in (["/Create", "/TN", UPDATE_TASK, "/RU", "SYSTEM", "/RL", "HIGHEST", "/SC", "ONCE", "/ST", "00:00", "/F", "/TR", tr],
                 ["/Run", "/TN", UPDATE_TASK]):
        r = run(["schtasks.exe", *args], capture_output=True, text=True)
        if r.returncode != 0:
            raise T.UpdateError(f"could not start the update task (schtasks {args[0]}): {(r.stderr or r.stdout).strip()}")


def install(from_dir: Path, kind: str, run=subprocess.run, popen=subprocess.Popen, log=print, launch=None) -> int:
    s = spec()
    work = _private_copy(Path(from_dir))
    v = T.verify_dir(s, work, kind, run=run)
    log(f"verified {v['asset']} (signature {v['key_id']}, SHA-256 {v['sha256'][:16]}..., {v['authenticode']})")
    if v["version"] and not T.newer(v["version"], s.current) and not os.environ.get("PAAT_UPDATE_ALLOW_SAME"):
        log(f"{v['version']} is not newer than the installed {s.current}: nothing to do")
        return 0
    if kind.startswith("msi"):
        # install.ps1 stops every process under the install prefix (this CLI included), and a remote (WinRM/SSH) session
        # kills its child processes when it ends, so a one-shot SYSTEM scheduled task does the work and then deletes itself.
        logf = work / "install.log"
        ps1 = work / "run-update.ps1"
        ps1.write_text(
            f"$log = '{logf}'\r\n& {{\r\n  Start-Sleep -Seconds 3\r\n"
            f"  $p = Start-Process msiexec.exe -ArgumentList '/i','\"{v['path']}\"','/qn','/norestart','/l*v','\"{work / 'msi.log'}\"' -Wait -PassThru\r\n"
            "  if ($p.ExitCode -notin 0,3010) { \"msiexec failed: $($p.ExitCode)\"; return }\r\n"
            f"  & '{SETUP_PS1}'\r\n  \"done: PAAT {v['version'] or ''}\"\r\n}} *>&1 | Out-File -Encoding utf8 $log\r\n"
            f"schtasks.exe /Delete /TN '{UPDATE_TASK}' /F | Out-Null\r\n", encoding="utf-8")
        (launch or _launch_task)(ps1)
        log(f"installing in the background (scheduled task '{UPDATE_TASK}' as SYSTEM: msiexec, then install.ps1). "
            f"Log: {logf}. The GUI restarts in about a minute.")
        return 0
    if kind == "source":
        import tarfile
        dest = Path(tempfile.mkdtemp(prefix="paat-src-"))
        with tarfile.open(v["path"]) as t:
            t.extractall(dest, filter="data")
        roots = [p for p in dest.iterdir() if p.is_dir()]
        root = roots[0] if len(roots) == 1 else dest
        log(f"running {root / 'install.sh'}")
        return run(["bash", str(root / "install.sh")] + os.environ.get("PAAT_INSTALL_ARGS", "").split(), cwd=str(root)).returncode
    for line in T.steps(s, kind, v):
        log(line)
    return 3


def cli(args) -> int:
    s = spec()
    kind = args.kind or detect_kind()
    if args.from_dir and not args.install:
        try:
            v = T.verify_dir(s, Path(args.from_dir), kind)
        except T.UpdateError as e:
            print(f"refused: {e}")
            return 2
        print(f"verified {v['asset']} {v.get('version') or ''} (signature {v['key_id']}, {v['authenticode']})")
        for line in T.steps(s, kind, v):
            print("  " + line)
        return 0
    if args.install:
        if not _is_admin():
            print("run elevated (Windows: an Administrator prompt; Linux: sudo)")
            return 2
        src = args.from_dir
        if not src:
            r = download_latest(pre=args.pre or None, kind=kind)
            T.cli_print(r)
            if r["status"] != "downloaded":
                return 0 if r["status"] == "up-to-date" else 1
            src = r["verified"]["dir"]
        try:
            return install(Path(src), kind)
        except T.UpdateError as e:
            print(f"refused: {e}")
            return 2
    if args.download:
        r = download_latest(pre=args.pre or None, kind=kind)
    else:
        r = check(pre=args.pre or None)
    if args.json:
        import json
        print(json.dumps(r, indent=2, default=str))
    else:
        print(f"installed: PAAT {s.current} ({kind})")
        T.cli_print(r)
        for line in (r.get("verified") or {}).get("steps", []):
            print("  " + line)
    return {"update-available": 10, "up-to-date": 0, "downloaded": 0, "no-release": 0}.get(r["status"], 1)


def add_parser(sub) -> None:
    p = sub.add_parser("update", help="Check GitHub for a newer PAAT release, download and verify it, or install it (only when you run it)")
    p.add_argument("--pre", action="store_true", help="include pre-releases")
    p.add_argument("--download", action="store_true", help="download and verify the newest release (signature + SHA-256 + Authenticode)")
    p.add_argument("--install", action="store_true", help="install it (elevated). With --from, installs that verified folder")
    p.add_argument("--from", dest="from_dir", help="offline / air-gapped: a folder with SHA256SUMS, SHA256SUMS.sig and the package")
    p.add_argument("--kind", choices=["msi", "msi-offline", "source", "container"], help="override install-type detection")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cli)



"""MMIT "Check for updates" (About page button, global admins) and `python -m app.updates`. Shared module: app/toolupdate.py.

Runs only when an admin clicks or runs the command: no background or scheduled checks, no telemetry, no install ID sent.
Looks for `mmit-v*` releases (default repo firehuge/network-tools, public; MMIT_UPDATE_REPO overrides, and
MMIT_UPDATE_TOKEN_FILE allows a private mirror). A download is kept only if SHA256SUMS carries a valid Ed25519
signature from the pinned MMIT release key and the source tarball matches it. Installing is the existing safe
upgrade script (backup, health check, rollback), run by an administrator on the host.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import meta, toolupdate as T

PINNED_KEYS = {"mmit-release-2026-1": "NyA7zlVncBChMZG2C6bNxzHk9UzluaH6JbIM649DLZE="}
REVOKED_KEYS: dict[str, str] = {}
LATEST_URL = os.environ.get("MMIT_LATEST_URL", meta.LATEST_URL)


def spec() -> T.ToolSpec:
    return T.ToolSpec(
        name="mmit", display="MMIT", tag_prefix="mmit-v", current=meta.APP_VERSION, env="MMIT", latest_url=LATEST_URL,
        repo=os.environ.get("MMIT_UPDATE_REPO", "firehuge/network-tools"),
        cli="python -m app.updates", pinned_keys=PINNED_KEYS, revoked_keys=REVOKED_KEYS,
        assets={"server": r"mmit-src-[0-9][0-9A-Za-z.+-]*\.tar\.gz", "container": r"mmit-src-[0-9][0-9A-Za-z.+-]*\.tar\.gz"},
        steps={"server": ['tar -xzf "{path}" -C /tmp',
                          "sudo MMIT_ACCEPT_LICENSE=yes bash /tmp/mmit-src-{version}/install/server/upgrade.sh   (backup, health check, rollback)"],
               "container": ['tar -xzf "{path}" -C /tmp && cd /tmp/mmit-src-{version}/install/container',
                             "sudo MMIT_ACCEPT_LICENSE=yes bash upgrade.sh   (volume backup, rebuild, health check, rollback)"]})


def detect_kind() -> str:
    forced = os.environ.get("MMIT_INSTALL_KIND", "")
    if forced:
        return forced
    if os.path.exists("/.dockerenv") or os.path.exists("/run/.containerenv") or os.environ.get("container"):
        return "container"
    return "server"


def updates_dir() -> Path:
    from .db import DATA_DIR
    return Path(DATA_DIR) / "updates"


def check(pre=None, http_get=None) -> dict:
    r = T.check(spec(), pre=pre, http_get=http_get)
    r["kind"] = detect_kind()
    return r


def download_latest(pre=None, http_get=None, dest=None) -> dict:
    r = check(pre=pre, http_get=http_get)
    if r["status"] != "update-available":
        return r
    rel = r["latest"]
    try:
        v = T.download(spec(), rel, r["kind"], Path(dest or updates_dir()) / rel["version"], http_get=http_get)
    except T.UpdateError as e:
        return {**r, "status": "refused", "message": f"Download refused: {e}"}
    out = {**r, "status": "downloaded", "verified": v,
            "message": f"MMIT {rel['version']} downloaded and verified (signature {v['key_id']}, SHA-256 match). "
                       "An administrator can install it from About (Install), or run the steps below."}
    try:
        save_verified(out)
    except OSError:
        pass
    return out


DISCLAIMER = ("Installing replaces the MMIT application code and restarts the service (a few minutes of downtime). "
              "The upgrade script backs up the database and app first and rolls back if the health check fails. "
              "Provided as is, without warranty (Apache-2.0 sections 7-8).")


def save_verified(r: dict) -> None:
    """After a verified download, remember what was verified (the Install button is offered only for this)."""
    v = r.get("verified") or {}
    ver = (r.get("latest") or {}).get("version") or v.get("version")
    tgz = updates_dir() / str(ver) / f"mmit-src-{ver}.tar.gz"
    if tgz.is_file():
        (updates_dir() / "verified.json").write_text(json.dumps({"version": ver, "sha256": T.sha256_file(tgz), "key_id": v.get("key_id", "")}))


def verified_ready():
    """The verified package that may be installed, or None (missing, changed on disk, or not newer)."""
    try:
        j = json.loads((updates_dir() / "verified.json").read_text())
        tgz = updates_dir() / j["version"] / f"mmit-src-{j['version']}.tar.gz"
        if not tgz.is_file() or T.sha256_file(tgz) != j["sha256"] or not T.newer(j["version"], meta.APP_VERSION):
            return None
        return j
    except (OSError, ValueError, KeyError):
        return None


def request_install(version: str, ack: bool, when: str, at_epoch, who: str, now_epoch=None) -> dict:
    """Write the install request the root helper (mmit-update.path / .timer) picks up. Never runs anything itself."""
    import time
    if not ack:
        return {"ok": False, "message": "Tick the box to acknowledge the disclaimer before installing."}
    v = verified_ready()
    if not v or v["version"] != version:
        return {"ok": False, "message": "Install is only offered after a verified download of a newer version. Download and verify again."}
    t0 = int(now_epoch or time.time())
    if when == "later":
        if not at_epoch or at_epoch <= t0:
            return {"ok": False, "message": "Pick a time in the future for Schedule later."}
        at = int(at_epoch)
    else:
        at = t0
    req = {"version": version, "sha256": v["sha256"], "when": at, "requested_by": who, "requested_at": t0, "acknowledged": True}
    p = updates_dir() / "install-request.json"
    tmp = p.with_suffix(".tmp"); tmp.write_text(json.dumps(req)); os.replace(tmp, p)
    return {"ok": True, "request": req,
            "message": (f"Install of MMIT {version} requested now. The installer service re-verifies the package and runs the safe upgrade; "
                        "this page will be unavailable for a few minutes.") if when != "later" else
                       f"Install of MMIT {version} scheduled. You can cancel it until then."}


def install_state() -> dict:
    out = {}
    for k in ("request", "result"):
        try:
            out[k] = json.loads((updates_dir() / f"install-{k}.json").read_text())
        except (OSError, ValueError):
            out[k] = None
    return out


def cancel_install() -> bool:
    p = updates_dir() / "install-request.json"
    if p.exists():
        p.unlink()
        return True
    return False


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m app.updates", description="Check for, download and verify a newer MMIT release (only when you run it)")
    p.add_argument("--pre", action="store_true", help="include pre-releases")
    p.add_argument("--download", action="store_true", help="download and verify the newest release")
    p.add_argument("--from", dest="from_dir", help="offline: verify a folder with SHA256SUMS, SHA256SUMS.sig and mmit-src-<v>.tar.gz")
    p.add_argument("--json", action="store_true")
    a = p.parse_args(argv)
    s = spec()
    kind = detect_kind()
    if a.from_dir:
        try:
            v = T.verify_dir(s, a.from_dir, kind)
        except T.UpdateError as e:
            print(f"refused: {e}")
            return 2
        print(f"verified {v['asset']} {v.get('version') or ''} (signature {v['key_id']})")
        for line in T.steps(s, kind, v):
            print("  " + line)
        return 0
    r = download_latest(pre=a.pre or None) if a.download else check(pre=a.pre or None)
    if a.json:
        print(json.dumps(r, indent=2, default=str))
    else:
        print(f"installed: MMIT {s.current} ({kind})")
        T.cli_print(r)
        for line in (r.get("verified") or {}).get("steps", []):
            print("  " + line)
    return {"update-available": 10, "up-to-date": 0, "downloaded": 0, "no-release": 0}.get(r["status"], 1)


if __name__ == "__main__":
    sys.exit(main())

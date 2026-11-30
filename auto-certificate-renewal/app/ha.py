"""Active/passive HA for ACR (see docs/HA.md).

ACR pushes certificates to devices, so two active nodes would race each other. HA is therefore
active/passive with a MANUAL (or externally fenced) promotion:

  ACR_HA_ROLE=primary   runs the scheduler, writes encrypted backups (ACR_BACKUP_DIR) that are shipped to the standby
  ACR_HA_ROLE=standby   GUI/API stay up read-mostly, the scheduler does NOT run, so nothing is issued or deployed;
                        `acr restore` of the newest shipped backup + ACR_HA_ROLE=primary promotes it
  unset / single        one node (default)

ACR_HA_PEER (https://other-node:8443) lets each node report whether the other is up (/healthz), and the
standby refuses to promote while the primary still answers unless forced.
"""
import os
import time
from pathlib import Path

import httpx


def role(cfg=None) -> str:
    r = (os.environ.get("ACR_HA_ROLE") or "single").lower()
    if r not in ("single", "primary", "standby"):
        raise ValueError("ACR_HA_ROLE must be single, primary or standby")
    return r


def scheduler_allowed(cfg=None) -> bool:
    return role(cfg) != "standby"


def peer_health(timeout=3.0) -> dict:
    peer = os.environ.get("ACR_HA_PEER", "")
    if not peer:
        return {"peer": None}
    try:
        r = httpx.get(peer.rstrip("/") + "/healthz", timeout=timeout, verify=os.environ.get("ACR_HA_PEER_CA") or False)
        j = r.json() if r.status_code == 200 else {}
        return {"peer": peer, "up": r.status_code == 200, "role": j.get("role")}
    except Exception as e:
        return {"peer": peer, "up": False, "error": type(e).__name__}


def last_backup(cfg=None) -> dict:
    d = os.environ.get("ACR_BACKUP_DIR", "")
    if not d or not Path(d).is_dir():
        return {"dir": d or None}
    out = {"dir": d}
    for k, pre in (("db", "acr-db-"), ("key", "acr-vaultkey-")):
        files = sorted(Path(d).glob(pre + "*.acrbk"))
        if files:
            out[k] = {"file": files[-1].name, "age_s": int(time.time() - files[-1].stat().st_mtime)}
    return out


def status(cfg=None) -> dict:
    return {"role": role(cfg), "scheduler_allowed": scheduler_allowed(cfg), **{"peer": peer_health()}, "backup": last_backup(cfg)}

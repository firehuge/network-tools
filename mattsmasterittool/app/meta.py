"""Build / runtime identity for About, Diagnostics, and support bundles."""
from __future__ import annotations
import os, time, uuid
from pathlib import Path

APP_NAME = "Matt's Master IT Tool (MMIT)"
APP_VERSION = "0.45.0-beta.1"
RELEASE_CHANNEL = "Private build"   # the public export rewrites this line to "Public Beta" (scripts/set_release_channel.py)
LATEST_URL = "https://github.com/firehuge/network-tools/tree/main/mattsmasterittool"
SCHEMA_VERSION = "2026.11.10-release"
STARTED_AT = time.time()
ROOT = Path(__file__).resolve().parent.parent

def _git_commit() -> str:
    for p in (Path("/opt/mmit/data/DEPLOYED_COMMIT"), ROOT / "data" / "DEPLOYED_COMMIT"):
        try:
            t = p.read_text().strip()
            if t: return t[:40]
        except Exception:
            pass
    try:
        import subprocess
        r = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short", "HEAD"],
                           capture_output=True, text=True, timeout=2)
        if r.returncode == 0 and r.stdout.strip(): return r.stdout.strip()
    except Exception:
        pass
    return os.environ.get("MMIT_COMMIT", "unknown")

def _build_date() -> str:
    for p in (Path("/opt/mmit/data/BUILD_DATE"), ROOT / "data" / "BUILD_DATE"):
        try:
            t = p.read_text().strip()
            if t: return t
        except Exception:
            pass
    try:
        return time.strftime("%Y-%m-%d", time.localtime((ROOT / "app").stat().st_mtime))
    except Exception:
        return "unknown"

def install_id() -> str:
    try:
        from .main_p2 import setting, setset
        v = setting("install_id", "") or setting("cfg_install_id", "")
        if v: return v
        try:
            from .p4 import cfgcopy
            return cfgcopy.install_id()
        except Exception:
            pass
        v = uuid.uuid4().hex
        setset("install_id", v)
        return v
    except Exception:
        return "unknown"

def uptime_s() -> int:
    return max(0, int(time.time() - STARTED_AT))

def uptime_human() -> str:
    up = uptime_s()
    return f"{up // 86400}d {up % 86400 // 3600}h {up % 3600 // 60}m"

def build_info() -> dict:
    return {
        "app_name": APP_NAME,
        "version": APP_VERSION,
        "git_commit": _git_commit(),
        "build_date": _build_date(),
        "schema_version": SCHEMA_VERSION,
        "install_id": install_id(),
        "uptime_s": uptime_s(),
        "uptime": uptime_human(),
        "started_at": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(STARTED_AT)),
    }


# About page, Agent-based (servers & endpoints): what the shipped agents (agent/mmit_agent.py, agent/mmit-agent.ps1) and the FIM scripts really do.
# Every cell is checked against the code: dnf/apt inventory + patching, Windows Update (WUA) patching (installs are opt-in with MMIT_ENABLE_PATCHING=1),
# FIM = separate bash / PowerShell push scripts, hardening = STIG/CIS checklists + evidence (no automatic push to servers), certificates = agent-reported
# inventory and expiry (live certificate push is PAN-OS only in this version).
_LINUX_AGENT = "MMIT Agent (systemd, Python)"
_HARDEN = "Checklists & evidence (STIG / CIS)"
_CERT = "Inventory & expiry alerts"
AGENT_ROWS = [
    {"label": "AlmaLinux / RHEL / Rocky Linux", "agent": _LINUX_AGENT, "metrics": "Yes (CPU, memory, disk, uptime; packages via rpm)",
     "patching": "Yes (dnf: security flags, dry run, opt-in install)", "harden": _HARDEN, "fim": "Yes (bash script)", "certs": _CERT},
    {"label": "Debian / Ubuntu", "agent": _LINUX_AGENT, "metrics": "Yes (CPU, memory, disk, uptime; packages via dpkg)",
     "patching": "Yes (apt: dry run, opt-in install)", "harden": _HARDEN, "fim": "Yes (bash script)", "certs": _CERT},
    {"label": "Fedora", "agent": _LINUX_AGENT, "metrics": "Yes (CPU, memory, disk, uptime; packages via rpm)",
     "patching": "Yes (dnf: dry run, opt-in install)", "harden": "Manual checklists & evidence", "fim": "Yes (bash script)", "certs": _CERT},
    {"label": "macOS", "agent": "MMIT Agent (Python)", "metrics": "Yes (CPU, memory, disk, uptime; no package inventory)",
     "patching": "", "harden": "", "fim": "", "certs": _CERT},
    {"label": "Windows Server / Desktop", "agent": "MMIT Agent (PowerShell, scheduled task; no Python)", "metrics": "Yes (CPU, memory, disk, uptime, services, installed programs)",
     "patching": "Yes (Windows Update: dry run, opt-in install)", "harden": _HARDEN, "fim": "Yes (PowerShell script)", "certs": "Inventory & expiry alerts (LocalMachine\\My, IIS bindings tagged)"},
]

def agent_rows():
    return sorted(AGENT_ROWS, key=lambda r: r["label"].lower())

def supported_devices() -> dict:
    """About page: what each device family supports, built from the live connector tables (so it never drifts).
    Rows and agent platforms are alphabetical."""
    from . import agentless as al, agents as ag
    from .p4 import netcfg, fwretrieve, harden
    from . import certauto
    keys = set(al.VENDORS) | set(netcfg.VENDORS)
    rows = []
    for k in keys:
        label = al.VENDORS[k]["label"] if k in al.VENDORS else netcfg.VENDORS[k]
        rows.append({
            "label": label,
            "monitoring": ", ".join(m.upper() for m in al.VENDORS.get(k, {}).get("methods", [])),
            "backup": ", ".join(m.upper() for m in netcfg.METHODS.get(k, [])),
            "rules": ", ".join(m.upper() for m in fwretrieve.SUPPORTED.get(k, ())),
            "harden": "Yes" if k in harden.FIXES else "",
            "certs": "Yes" if k in certauto.VENDOR_KIND else "",
        })
    rows.sort(key=lambda r: r["label"].lower())
    from .p4 import meraki as _mk, cisco_dnac as _dn, juniper_mist as _jm, netbox as _nb
    # cloud-managed / controller API sources (read-only), not agentless / netcfg connectors
    rows.extend(_mk.SUPPORTED_ROWS + _dn.SUPPORTED_ROWS + _jm.SUPPORTED_ROWS + _nb.SUPPORTED_ROWS)
    rows.sort(key=lambda r: r["label"].lower())
    from .p4 import vulnscan
    return {"devices": rows, "agent_rows": agent_rows(), "agents": sorted(ag.PLATFORMS.values(), key=str.lower), "vuln_os": vulnscan.SCAN_OS,
            "cert_adapters": [a["label"] for a in certauto.supported_adapters()]}

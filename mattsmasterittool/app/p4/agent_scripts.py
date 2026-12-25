"""Agent Script Runner: Top-20 built-in IT troubleshooting & maintenance scripts (10 Linux Bash +
10 Windows PowerShell) plus custom script authoring over the outbound-443 agent.

Security model (NIST 800-53 CM-7, AC-5, AC-6, SI-7, AU-2):
- Off-by-default per host (server-side host policy + agent-side local opt-in sentinel/env).
- Every script is SHA-256 content-pinned and every approved job carries an HMAC-SHA256 signature.
- Read-only built-in diagnostics execute on 1-click for authorized operators; maintenance and
  custom scripts require two-person approval (distinct requester and approver).
- Bounded script size (64 KB), bounded execution timeout (5-300s), bounded stdout/stderr capture,
  full hash-chained audit trail, and automatic compliance evidence emission.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import re
from typing import Any

from fastapi import APIRouter, Depends, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .. import agents, security
from ..db import ex, now, q
from ..main import audit, render, user
from ..main_p2 import go
from . import tenancy as ten

router = APIRouter()

VIEW_ROLES = ("Server", "Network", "ISSO", "Admin", "Auditor")
RUN_ROLES = ("Server", "Network", "ISSO", "Admin")
APPROVER_ROLES = ("Admin", "ISSO", "Server")

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,63}$")
MAX_SCRIPT_BYTES = 65536
MAX_STDOUT_CHARS = 16000
MAX_STDERR_CHARS = 8000
MIN_TIMEOUT_SEC = 5
MAX_TIMEOUT_SEC = 300

SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_scripts(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  slug TEXT NOT NULL,
  name TEXT NOT NULL,
  platform TEXT NOT NULL DEFAULT 'linux',
  category TEXT NOT NULL DEFAULT 'diagnostics',
  risk_tier TEXT NOT NULL DEFAULT 'read_only',
  description TEXT DEFAULT '',
  body TEXT NOT NULL,
  sha256 TEXT NOT NULL,
  timeout_sec INTEGER NOT NULL DEFAULT 60,
  builtin INTEGER NOT NULL DEFAULT 0,
  created_by TEXT DEFAULT '',
  created_ts TEXT NOT NULL,
  updated_ts TEXT NOT NULL,
  UNIQUE(org_id, slug)
);
CREATE INDEX IF NOT EXISTS ix_as_platform ON agent_scripts(platform, builtin);

CREATE TABLE IF NOT EXISTS agent_script_hosts(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 0,
  allow_custom INTEGER NOT NULL DEFAULT 0,
  max_timeout_sec INTEGER NOT NULL DEFAULT 120,
  notes TEXT DEFAULT '',
  updated_by TEXT DEFAULT '',
  updated_ts TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_ash_org ON agent_script_hosts(org_id);

CREATE TABLE IF NOT EXISTS agent_script_jobs(
  id INTEGER PRIMARY KEY,
  org_id INTEGER,
  asset_id INTEGER NOT NULL,
  script_id INTEGER NOT NULL,
  script_slug TEXT NOT NULL,
  script_name TEXT NOT NULL,
  platform TEXT NOT NULL DEFAULT 'linux',
  risk_tier TEXT NOT NULL DEFAULT 'read_only',
  script_sha256 TEXT NOT NULL,
  script_body TEXT NOT NULL,
  timeout_sec INTEGER NOT NULL DEFAULT 60,
  reason TEXT NOT NULL DEFAULT '',
  ticket_ref TEXT DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  requested_by TEXT NOT NULL,
  requested_ts TEXT NOT NULL,
  approved_by TEXT DEFAULT '',
  approved_ts TEXT DEFAULT '',
  rejected_by TEXT DEFAULT '',
  rejected_ts TEXT DEFAULT '',
  decision_note TEXT DEFAULT '',
  dispatched_ts TEXT DEFAULT '',
  completed_ts TEXT DEFAULT '',
  exit_code INTEGER,
  stdout TEXT DEFAULT '',
  stderr TEXT DEFAULT '',
  duration_ms INTEGER DEFAULT 0,
  signature TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_asj_asset_status ON agent_script_jobs(asset_id, status);
CREATE INDEX IF NOT EXISTS ix_asj_org ON agent_script_jobs(org_id);
"""

# Top 20 IT troubleshooting & maintenance scripts (10 Linux Bash + 10 Windows PowerShell)
BUILTIN_SCRIPTS: list[dict[str, Any]] = [
    # --- 10 Linux (Bash) ---
    {
        "slug": "linux-disk-inode-health",
        "name": "Disk & Inode Health Check",
        "platform": "linux",
        "category": "storage",
        "risk_tier": "read_only",
        "timeout_sec": 30,
        "description": "Report filesystem capacity, inode exhaustion, and top /var space consumers.",
        "body": (
            "#!/usr/bin/env bash\n"
            "set -uo pipefail\n"
            "echo '=== FILESYSTEM USAGE ==='\n"
            "df -hT -x tmpfs -x devtmpfs -x squashfs 2>/dev/null || df -h\n"
            "echo '=== INODE USAGE ==='\n"
            "df -ih -x tmpfs -x devtmpfs -x squashfs 2>/dev/null || df -i\n"
            "echo '=== TOP /var DIRECTORIES ==='\n"
            "du -xh --max-depth=2 /var 2>/dev/null | sort -hr | head -n 15 || true\n"
        ),
    },
    {
        "slug": "linux-cpu-mem-hogs",
        "name": "Top CPU & Memory Processes",
        "platform": "linux",
        "category": "performance",
        "risk_tier": "read_only",
        "timeout_sec": 20,
        "description": "Show load average, memory/swap pressure, and top 15 CPU and RSS processes.",
        "body": (
            "#!/usr/bin/env bash\n"
            "set -uo pipefail\n"
            "echo '=== UPTIME & LOAD ==='\n"
            "uptime\n"
            "echo '=== MEMORY ==='\n"
            "free -h\n"
            "echo '=== TOP 15 BY CPU ==='\n"
            "ps -eo pid,ppid,user,%cpu,%mem,etime,comm --sort=-%cpu | head -n 16\n"
            "echo '=== TOP 15 BY MEMORY ==='\n"
            "ps -eo pid,ppid,user,%cpu,%mem,rss,comm --sort=-%mem | head -n 16\n"
        ),
    },
    {
        "slug": "linux-failed-services",
        "name": "Failed Systemd Units & Recent Errors",
        "platform": "linux",
        "category": "services",
        "risk_tier": "read_only",
        "timeout_sec": 30,
        "description": "List failed systemd units and the last 25 priority-error journal lines.",
        "body": (
            "#!/usr/bin/env bash\n"
            "set -uo pipefail\n"
            "echo '=== FAILED UNITS ==='\n"
            "systemctl --failed --no-pager 2>&1 || true\n"
            "echo '=== RECENT JOURNAL ERRORS ==='\n"
            "journalctl -p err -n 25 --no-pager 2>&1 || true\n"
        ),
    },
    {
        "slug": "linux-listening-ports",
        "name": "Listening Sockets & Owning Processes",
        "platform": "linux",
        "category": "network",
        "risk_tier": "read_only",
        "timeout_sec": 20,
        "description": "Enumerate all listening TCP/UDP sockets with local addresses and process names.",
        "body": (
            "#!/usr/bin/env bash\n"
            "set -uo pipefail\n"
            "echo '=== LISTENING SOCKETS ==='\n"
            "ss -tulnp 2>/dev/null || ss -tuln\n"
        ),
    },
    {
        "slug": "linux-dns-connectivity",
        "name": "DNS, Interfaces & Default Route Check",
        "platform": "linux",
        "category": "network",
        "risk_tier": "read_only",
        "timeout_sec": 25,
        "description": "Inspect IP addresses, routing table, resolv.conf, and resolver responsiveness.",
        "body": (
            "#!/usr/bin/env bash\n"
            "set -uo pipefail\n"
            "echo '=== INTERFACES ==='\n"
            "ip -br addr\n"
            "echo '=== ROUTES ==='\n"
            "ip route show\n"
            "echo '=== RESOLV.CONF ==='\n"
            "cat /etc/resolv.conf 2>/dev/null || true\n"
            "echo '=== RESOLVER TEST ==='\n"
            "getent hosts localhost || true\n"
        ),
    },
    {
        "slug": "linux-ntp-time-sync",
        "name": "NTP / Chrony Time Synchronization Check",
        "platform": "linux",
        "category": "time",
        "risk_tier": "read_only",
        "timeout_sec": 20,
        "description": "Verify system clock sync status, timezone, and chrony/timesyncd drift.",
        "body": (
            "#!/usr/bin/env bash\n"
            "set -uo pipefail\n"
            "echo '=== TIMEDATECTL ==='\n"
            "timedatectl status 2>&1 || date -u\n"
            "if command -v chronyc >/dev/null 2>&1; then\n"
            "  echo '=== CHRONY TRACKING ==='\n"
            "  chronyc tracking 2>&1 || true\n"
            "  echo '=== CHRONY SOURCES ==='\n"
            "  chronyc sources 2>&1 || true\n"
            "fi\n"
        ),
    },
    {
        "slug": "linux-local-tls-certs",
        "name": "Local TLS Certificate Expiry Audit",
        "platform": "linux",
        "category": "security",
        "risk_tier": "read_only",
        "timeout_sec": 45,
        "description": "Scan standard TLS directories for PEM certificates and report subject and expiry dates.",
        "body": (
            "#!/usr/bin/env bash\n"
            "set -uo pipefail\n"
            "echo '=== LOCAL TLS CERTIFICATES ==='\n"
            "for d in /etc/ssl/localcerts /etc/pki/tls/certs /etc/nginx/ssl /etc/letsencrypt/live; do\n"
            "  [ -d \"$d\" ] || continue\n"
            "  find \"$d\" -maxdepth 3 -type f \\( -name '*.pem' -o -name '*.crt' \\) 2>/dev/null | head -n 40 | while read -r f; do\n"
            "    out=$(openssl x509 -in \"$f\" -noout -subject -enddate 2>/dev/null | tr '\\n' ' ') || continue\n"
            "    echo \"$f -> $out\"\n"
            "  done\n"
            "done\n"
        ),
    },
    {
        "slug": "linux-auth-failures",
        "name": "Recent Failed Logins & Auth Audit",
        "platform": "linux",
        "category": "security",
        "risk_tier": "read_only",
        "timeout_sec": 25,
        "description": "Inspect recent authentication failures and active logged-in sessions.",
        "body": (
            "#!/usr/bin/env bash\n"
            "set -uo pipefail\n"
            "echo '=== ACTIVE SESSIONS ==='\n"
            "who 2>/dev/null || true\n"
            "echo '=== RECENT AUTH FAILURES ==='\n"
            "journalctl -u ssh -u sshd -n 30 --no-pager 2>/dev/null | grep -Ei 'fail|invalid|denied|error' | tail -n 20 || true\n"
        ),
    },
    {
        "slug": "linux-pending-updates",
        "name": "Pending OS & Security Package Updates",
        "platform": "linux",
        "category": "patching",
        "risk_tier": "read_only",
        "timeout_sec": 60,
        "description": "List available OS package upgrades (apt on Debian/Ubuntu or dnf on RHEL/Fedora/Rocky).",
        "body": (
            "#!/usr/bin/env bash\n"
            "set -uo pipefail\n"
            "if command -v apt >/dev/null 2>&1; then\n"
            "  echo '=== APT UPGRADABLE ==='\n"
            "  apt list --upgradable 2>/dev/null | head -n 50\n"
            "elif command -v dnf >/dev/null 2>&1; then\n"
            "  echo '=== DNF CHECK-UPDATE ==='\n"
            "  dnf -q check-update 2>/dev/null | head -n 50 || true\n"
            "else\n"
            "  echo 'No supported package manager (apt/dnf) found'\n"
            "fi\n"
        ),
    },
    {
        "slug": "linux-journal-vacuum",
        "name": "Vacuum Systemd Journal (>200M / >14d)",
        "platform": "linux",
        "category": "maintenance",
        "risk_tier": "maintenance",
        "timeout_sec": 45,
        "description": "Reclaim disk space by pruning systemd journal logs older than 14 days or above 200 MB.",
        "body": (
            "#!/usr/bin/env bash\n"
            "set -uo pipefail\n"
            "echo '=== BEFORE ==='\n"
            "journalctl --disk-usage 2>&1 || true\n"
            "journalctl --vacuum-size=200M --vacuum-time=14d 2>&1 || true\n"
            "echo '=== AFTER ==='\n"
            "journalctl --disk-usage 2>&1 || true\n"
        ),
    },
    # --- 10 Windows (PowerShell) ---
    {
        "slug": "win-disk-volume-health",
        "name": "Disk Volumes & Free Space Audit",
        "platform": "windows",
        "category": "storage",
        "risk_tier": "read_only",
        "timeout_sec": 30,
        "description": "List fixed volumes, free GB, percent free, and flag volumes below 15% free.",
        "body": (
            "$ErrorActionPreference = 'Continue'\n"
            "Get-Volume | Where-Object { $_.DriveLetter } | Select-Object DriveLetter, FileSystemLabel, HealthStatus,\n"
            "  @{N='SizeGB';E={[math]::Round($_.Size/1GB,2)}},\n"
            "  @{N='FreeGB';E={[math]::Round($_.SizeRemaining/1GB,2)}},\n"
            "  @{N='PctFree';E={if($_.Size -gt 0){[math]::Round(($_.SizeRemaining/$_.Size)*100,1)}else{0}}} |\n"
            "  Format-Table -AutoSize | Out-String -Width 160\n"
        ),
    },
    {
        "slug": "win-cpu-mem-hogs",
        "name": "Top CPU & Memory Processes",
        "platform": "windows",
        "category": "performance",
        "risk_tier": "read_only",
        "timeout_sec": 30,
        "description": "Report OS memory utilization and top 15 processes by CPU and WorkingSet memory.",
        "body": (
            "$os = Get-CimInstance Win32_OperatingSystem\n"
            "$tot = [math]::Round($os.TotalVisibleMemorySize/1MB,2)\n"
            "$free = [math]::Round($os.FreePhysicalMemory/1MB,2)\n"
            "Write-Output \"Memory: $free GB free / $tot GB total (Boot: $($os.LastBootUpTime))\"\n"
            "Write-Output '=== TOP 15 MEMORY ==='\n"
            "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 15 Id, ProcessName, @{N='MemMB';E={[math]::Round($_.WorkingSet64/1MB,1)}}, @{N='CPU';E={[math]::Round($_.CPU,1)}} | Format-Table -AutoSize | Out-String -Width 160\n"
        ),
    },
    {
        "slug": "win-stopped-auto-services",
        "name": "Stopped Automatic Services Audit",
        "platform": "windows",
        "category": "services",
        "risk_tier": "read_only",
        "timeout_sec": 30,
        "description": "Identify Windows services configured for Automatic start that are not currently running.",
        "body": (
            "Get-CimInstance Win32_Service -Filter \"StartMode='Auto' AND State!='Running'\" |\n"
            "  Select-Object Name, DisplayName, State, StartMode, ExitCode |\n"
            "  Format-Table -AutoSize | Out-String -Width 160\n"
        ),
    },
    {
        "slug": "win-eventlog-critical",
        "name": "Recent System & App Critical/Error Events (24h)",
        "platform": "windows",
        "category": "diagnostics",
        "risk_tier": "read_only",
        "timeout_sec": 45,
        "description": "Pull the last 25 Critical and Error entries from System and Application event logs (24h).",
        "body": (
            "$since = (Get-Date).AddHours(-24)\n"
            "Get-WinEvent -FilterHashtable @{LogName=@('System','Application'); Level=@(1,2); StartTime=$since} -MaxEvents 25 -ErrorAction SilentlyContinue |\n"
            "  Select-Object TimeCreated, LogName, Id, LevelDisplayName, ProviderName, @{N='Msg';E={($_.Message -replace '\\s+',' ').Substring(0,[math]::Min(120,($_.Message -replace '\\s+',' ').Length))}} |\n"
            "  Format-Table -AutoSize | Out-String -Width 180\n"
        ),
    },
    {
        "slug": "win-listening-ports",
        "name": "Listening TCP Ports & Owning Processes",
        "platform": "windows",
        "category": "network",
        "risk_tier": "read_only",
        "timeout_sec": 30,
        "description": "Enumerate listening TCP sockets mapped to owning process IDs and names.",
        "body": (
            "$procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }\n"
            "Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Sort-Object LocalPort |\n"
            "  Select-Object LocalAddress, LocalPort, OwningProcess, @{N='Process';E={$procs[$_.OwningProcess]}} |\n"
            "  Format-Table -AutoSize | Out-String -Width 160\n"
        ),
    },
    {
        "slug": "win-dns-net-diag",
        "name": "DNS Client, NIC & Route Diagnostics",
        "platform": "windows",
        "category": "network",
        "risk_tier": "read_only",
        "timeout_sec": 30,
        "description": "Display active IP configuration, DNS servers, and default IPv4 routes.",
        "body": (
            "Write-Output '=== IP CONFIG ==='\n"
            "Get-NetIPConfiguration | Select-Object InterfaceAlias, @{N='IPv4';E={$_.IPv4Address.IPAddress -join ','}}, @{N='GW';E={$_.IPv4DefaultGateway.NextHop -join ','}}, @{N='DNS';E={$_.DNSServer.ServerAddresses -join ','}} | Format-Table -AutoSize | Out-String -Width 180\n"
            "Write-Output '=== DEFAULT ROUTES ==='\n"
            "Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object InterfaceAlias, NextHop, RouteMetric | Format-Table -AutoSize | Out-String -Width 160\n"
        ),
    },
    {
        "slug": "win-cert-store-expiry",
        "name": "LocalMachine Certificate Store Expiry Audit",
        "platform": "windows",
        "category": "security",
        "risk_tier": "read_only",
        "timeout_sec": 30,
        "description": "List LocalMachine\\My certificates sorted by NotAfter with days remaining.",
        "body": (
            "$now = Get-Date\n"
            "Get-ChildItem Cert:\\LocalMachine\\My -ErrorAction SilentlyContinue | Sort-Object NotAfter |\n"
            "  Select-Object Subject, NotAfter, @{N='DaysLeft';E={[math]::Round(($_.NotAfter - $now).TotalDays,1)}}, Thumbprint |\n"
            "  Format-Table -AutoSize | Out-String -Width 180\n"
        ),
    },
    {
        "slug": "win-firewall-winrm-status",
        "name": "Windows Firewall & WinRM Status Check",
        "platform": "windows",
        "category": "security",
        "risk_tier": "read_only",
        "timeout_sec": 30,
        "description": "Inspect Domain/Private/Public firewall profile state and WinRM service status.",
        "body": (
            "Write-Output '=== FIREWALL PROFILES ==='\n"
            "Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize | Out-String -Width 160\n"
            "Write-Output '=== WINRM SERVICE ==='\n"
            "Get-Service WinRM -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType | Format-Table -AutoSize | Out-String -Width 160\n"
        ),
    },
    {
        "slug": "win-pending-reboot-updates",
        "name": "Pending Reboot & Recent Hotfix Audit",
        "platform": "windows",
        "category": "patching",
        "risk_tier": "read_only",
        "timeout_sec": 45,
        "description": "Check CBS/Windows Update pending-reboot registry flags and list the 15 newest hotfixes.",
        "body": (
            "$cbs = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'\n"
            "$wu  = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'\n"
            "Write-Output \"PendingReboot: CBS=$cbs WindowsUpdate=$wu\"\n"
            "Write-Output '=== RECENT HOTFIXES ==='\n"
            "Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | Select-Object -First 15 HotFixID, Description, InstalledOn | Format-Table -AutoSize | Out-String -Width 160\n"
        ),
    },
    {
        "slug": "win-dns-cache-flush",
        "name": "Flush Windows DNS Client Cache",
        "platform": "windows",
        "category": "maintenance",
        "risk_tier": "maintenance",
        "timeout_sec": 20,
        "description": "Clear the local Windows DNS resolver cache to recover from stale DNS records.",
        "body": (
            "Clear-DnsClientCache\n"
            "Write-Output 'DNS client cache cleared successfully.'\n"
            "Get-Service Dnscache | Select-Object Name, Status | Format-Table -AutoSize | Out-String -Width 120\n"
        ),
    },
]


def script_sha256(body: str) -> str:
    return hashlib.sha256((body or "").encode("utf-8")).hexdigest()


def _signing_key() -> bytes:
    secret = getattr(security, "SECRET", None) or os.environ.get("ITOPS_SECRET") or "mmit-agent-scripts-key"
    return secret if isinstance(secret, bytes) else str(secret).encode("utf-8")


def sign_script_job(
    job_id: int,
    asset_id: int,
    script_id: int,
    sha256_hex: str,
    approved_by: str,
    approved_ts: str,
) -> str:
    msg = f"{int(job_id)}|{int(asset_id)}|{int(script_id)}|{sha256_hex}|{approved_by}|{approved_ts}".encode("utf-8")
    return hmac.new(_signing_key(), msg, hashlib.sha256).hexdigest()


def verify_script_job_signature(job: dict[str, Any]) -> bool:
    expected = sign_script_job(
        int(job["id"]),
        int(job["asset_id"]),
        int(job["script_id"]),
        str(job.get("script_sha256") or ""),
        str(job.get("approved_by") or ""),
        str(job.get("approved_ts") or ""),
    )
    return hmac.compare_digest(expected, str(job.get("signature") or ""))


def validate_slug(slug: str) -> str:
    s = (slug or "").strip().lower()
    if not s or not SLUG_RE.match(s):
        raise ValueError("slug must be 2-64 chars: lowercase letters, digits, ., _, or -")
    return s


def validate_timeout(val: Any, cap: int = MAX_TIMEOUT_SEC) -> int:
    try:
        t = int(val)
    except (TypeError, ValueError):
        t = 60
    return max(MIN_TIMEOUT_SEC, min(t, min(cap, MAX_TIMEOUT_SEC)))


def ensure_builtin_scripts() -> int:
    """Idempotently seed/refresh the 20 built-in IT scripts (org_id=0 = global built-in)."""
    ts = now()
    inserted = 0
    for s in BUILTIN_SCRIPTS:
        h = script_sha256(s["body"])
        existing = q(
            "SELECT id, sha256 FROM agent_scripts WHERE builtin=1 AND slug=?",
            (s["slug"],),
            one=True,
        )
        if not existing:
            ex(
                "INSERT INTO agent_scripts(org_id,slug,name,platform,category,risk_tier,description,body,sha256,timeout_sec,builtin,created_by,created_ts,updated_ts) "
                "VALUES(0,?,?,?,?,?,?,?,?,?,1,'system',?,?)",
                (
                    s["slug"],
                    s["name"],
                    s["platform"],
                    s["category"],
                    s["risk_tier"],
                    s["description"],
                    s["body"],
                    h,
                    int(s["timeout_sec"]),
                    ts,
                    ts,
                ),
            )
            inserted += 1
        elif existing.get("sha256") != h:
            ex(
                "UPDATE agent_scripts SET name=?, platform=?, category=?, risk_tier=?, description=?, body=?, sha256=?, timeout_sec=?, updated_ts=? WHERE id=?",
                (
                    s["name"],
                    s["platform"],
                    s["category"],
                    s["risk_tier"],
                    s["description"],
                    s["body"],
                    h,
                    int(s["timeout_sec"]),
                    ts,
                    int(existing["id"]),
                ),
            )
    return inserted


def migrate():
    try:
        ensure_builtin_scripts()
    except Exception:
        pass


def _allowed_orgs(u):
    if not u:
        return set()
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return None
    try:
        sc = ten.scope_for_user(u["username"])
        if sc is None:
            return None
        if isinstance(sc, dict):
            return {int(x) for x in (sc.get("allowed") or ())}
        return {int(x) for x in sc} if sc else set()
    except Exception:
        return set()


def _groups(u) -> set[str]:
    return {g.strip() for g in (u.get("groups") or "").split(",") if g.strip()}


def _is_readonly_member(u) -> bool:
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return False
    role = (u.get("role") or "").strip().lower()
    if role in ("customer", "readonly", "viewer") or "Customer" in _groups(u):
        return True
    try:
        mems = q("SELECT role FROM org_members WHERE username=?", (u["username"],))
        if mems and all((m.get("role") or "").lower() in ("readonly", "viewer") for m in mems):
            return True
    except Exception:
        pass
    return False


def _can_view(u) -> bool:
    if not u:
        return False
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return True
    if (u.get("role") or "").strip().lower() == "customer" or "Customer" in _groups(u):
        return False
    return bool(_groups(u) & set(VIEW_ROLES)) or (u.get("role") or "").lower() == "admin"


def _can_run(u) -> bool:
    if not u or _is_readonly_member(u):
        return False
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return True
    return bool(_groups(u) & set(RUN_ROLES)) or (u.get("role") or "").lower() == "admin"


def _can_approve(u) -> bool:
    if not u or _is_readonly_member(u):
        return False
    if u.get("platform_admin") or u.get("is_platform_admin"):
        return True
    if (u.get("role") or "").lower() == "admin":
        return True
    return bool(_groups(u) & set(APPROVER_ROLES))


def _get_scoped_asset(asset_id: int, allowed_orgs) -> dict[str, Any] | None:
    a = q("SELECT id, name, site, org_id FROM assets WHERE id=? AND COALESCE(demo,0)=0", (int(asset_id),), one=True)
    if not a:
        return None
    if allowed_orgs is not None and (a.get("org_id") is None or int(a["org_id"]) not in allowed_orgs):
        return None
    return dict(a)


def _scoped_assets(allowed_orgs) -> list[dict[str, Any]]:
    rows = q("SELECT id, name, site, org_id FROM assets WHERE COALESCE(demo,0)=0 ORDER BY name")
    if allowed_orgs is None:
        return list(rows)
    return [r for r in rows if r.get("org_id") is not None and int(r["org_id"]) in allowed_orgs]


def _default_org_id(u) -> int:
    allowed = _allowed_orgs(u)
    if allowed:
        return sorted(allowed)[0]
    row = q("SELECT id FROM orgs ORDER BY id LIMIT 1", one=True)
    return int(row["id"]) if row else 1


def list_scripts(allowed_orgs) -> list[dict[str, Any]]:
    ensure_builtin_scripts()
    rows = q("SELECT * FROM agent_scripts ORDER BY builtin DESC, platform ASC, category ASC, name ASC")
    out = []
    for r in rows:
        if int(r.get("builtin") or 0) == 1:
            out.append(dict(r))
        elif allowed_orgs is None or (r.get("org_id") is not None and int(r["org_id"]) in allowed_orgs):
            out.append(dict(r))
    return out


def set_host_policy(
    u,
    asset_id: int,
    enabled: bool,
    allow_custom: bool = False,
    max_timeout_sec: int = 120,
    notes: str = "",
) -> int:
    if not _can_approve(u):
        raise HTTPException(403, "insufficient permissions to configure host script policy")
    asset = _get_scoped_asset(asset_id, _allowed_orgs(u))
    if not asset:
        raise HTTPException(404, "asset not found")
    cap = validate_timeout(max_timeout_sec)
    ts = now()
    existing = q("SELECT id FROM agent_script_hosts WHERE asset_id=?", (int(asset_id),), one=True)
    if existing:
        ex(
            "UPDATE agent_script_hosts SET enabled=?, allow_custom=?, max_timeout_sec=?, notes=?, updated_by=?, updated_ts=? WHERE id=?",
            (1 if enabled else 0, 1 if (enabled and allow_custom) else 0, cap, (notes or "").strip()[:240], u["username"], ts, int(existing["id"])),
        )
        rid = int(existing["id"])
    else:
        rid = ex(
            "INSERT INTO agent_script_hosts(org_id,asset_id,enabled,allow_custom,max_timeout_sec,notes,updated_by,updated_ts) VALUES(?,?,?,?,?,?,?,?)",
            (asset.get("org_id"), int(asset_id), 1 if enabled else 0, 1 if (enabled and allow_custom) else 0, cap, (notes or "").strip()[:240], u["username"], ts),
        )
    audit(u, f"agent-scripts host policy: asset={asset['name']} (#{asset_id}) enabled={int(bool(enabled))} allow_custom={int(bool(enabled and allow_custom))} max_timeout={cap}s")
    return rid


def create_custom_script(
    u,
    slug: str,
    name: str,
    platform: str,
    body: str,
    category: str = "custom",
    risk_tier: str = "maintenance",
    description: str = "",
    timeout_sec: int = 60,
) -> int:
    if not _can_run(u):
        raise HTTPException(403, "insufficient permissions to author custom scripts")
    clean_slug = validate_slug(slug)
    clean_name = (name or "").strip()[:120]
    if not clean_name:
        raise ValueError("script name is required")
    plat = (platform or "linux").strip().lower()
    if plat not in ("linux", "windows"):
        raise ValueError("platform must be linux or windows")
    tier = (risk_tier or "maintenance").strip().lower()
    if tier not in ("read_only", "maintenance"):
        raise ValueError("risk_tier must be read_only or maintenance")
    raw_body = (body or "").replace("\r\n", "\n")
    if not raw_body.strip():
        raise ValueError("script body cannot be empty")
    if len(raw_body.encode("utf-8")) > MAX_SCRIPT_BYTES:
        raise HTTPException(413, f"script body exceeds {MAX_SCRIPT_BYTES} bytes")
    oid = _default_org_id(u)
    dup = q("SELECT id FROM agent_scripts WHERE (builtin=1 OR org_id=?) AND slug=?", (oid, clean_slug), one=True)
    if dup:
        raise HTTPException(409, f"script slug '{clean_slug}' already exists")
    h = script_sha256(raw_body)
    t = validate_timeout(timeout_sec)
    ts = now()
    sid = ex(
        "INSERT INTO agent_scripts(org_id,slug,name,platform,category,risk_tier,description,body,sha256,timeout_sec,builtin,created_by,created_ts,updated_ts) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,0,?,?,?)",
        (oid, clean_slug, clean_name, plat, (category or "custom").strip()[:48], tier, (description or "").strip()[:240], raw_body, h, t, u["username"], ts, ts),
    )
    audit(u, f"agent-scripts custom create #{sid}: slug={clean_slug} platform={plat} sha256={h[:12]}")
    return sid


def update_custom_script(
    u,
    script_id: int,
    name: str,
    body: str,
    category: str = "custom",
    risk_tier: str = "maintenance",
    description: str = "",
    timeout_sec: int = 60,
) -> None:
    if not _can_run(u):
        raise HTTPException(403, "insufficient permissions")
    row = q("SELECT * FROM agent_scripts WHERE id=?", (int(script_id),), one=True)
    if not row:
        raise HTTPException(404, "script not found")
    if int(row.get("builtin") or 0) == 1:
        raise HTTPException(400, "built-in scripts are read-only; create a custom script instead")
    allowed = _allowed_orgs(u)
    if allowed is not None and (row.get("org_id") is None or int(row["org_id"]) not in allowed):
        raise HTTPException(404, "script not found")
    raw_body = (body or "").replace("\r\n", "\n")
    if not raw_body.strip():
        raise ValueError("script body cannot be empty")
    if len(raw_body.encode("utf-8")) > MAX_SCRIPT_BYTES:
        raise HTTPException(413, f"script body exceeds {MAX_SCRIPT_BYTES} bytes")
    tier = (risk_tier or "maintenance").strip().lower()
    if tier not in ("read_only", "maintenance"):
        raise ValueError("risk_tier must be read_only or maintenance")
    h = script_sha256(raw_body)
    t = validate_timeout(timeout_sec)
    ex(
        "UPDATE agent_scripts SET name=?, category=?, risk_tier=?, description=?, body=?, sha256=?, timeout_sec=?, updated_ts=? WHERE id=?",
        ((name or row["name"]).strip()[:120], (category or "custom").strip()[:48], tier, (description or "").strip()[:240], raw_body, h, t, now(), int(script_id)),
    )
    audit(u, f"agent-scripts custom update #{script_id}: slug={row['slug']} sha256={h[:12]}")


def delete_custom_script(u, script_id: int) -> None:
    if not _can_approve(u):
        raise HTTPException(403, "insufficient permissions")
    row = q("SELECT * FROM agent_scripts WHERE id=?", (int(script_id),), one=True)
    if not row:
        raise HTTPException(404, "script not found")
    if int(row.get("builtin") or 0) == 1:
        raise HTTPException(400, "built-in scripts cannot be deleted")
    allowed = _allowed_orgs(u)
    if allowed is not None and (row.get("org_id") is None or int(row["org_id"]) not in allowed):
        raise HTTPException(404, "script not found")
    ex("DELETE FROM agent_scripts WHERE id=?", (int(script_id),))
    audit(u, f"agent-scripts custom delete #{script_id}: slug={row['slug']}")


def request_script_run(
    u,
    script_id: int,
    asset_ids: list[int],
    reason: str = "",
    ticket_ref: str = "",
) -> list[int]:
    if not _can_run(u):
        raise HTTPException(403, "insufficient permissions to run scripts")
    ensure_builtin_scripts()
    sc = q("SELECT * FROM agent_scripts WHERE id=?", (int(script_id),), one=True)
    if not sc:
        raise HTTPException(404, "script not found")
    allowed = _allowed_orgs(u)
    if int(sc.get("builtin") or 0) == 0 and allowed is not None and (sc.get("org_id") is None or int(sc["org_id"]) not in allowed):
        raise HTTPException(404, "script not found")
    clean_ids = sorted({int(x) for x in asset_ids if str(x).strip().isdigit()})
    if not clean_ids:
        raise ValueError("select at least one target host")
    is_custom = int(sc.get("builtin") or 0) == 0
    needs_two_person = is_custom or (sc.get("risk_tier") != "read_only")
    clean_reason = (reason or f"Run {sc['name']}").strip()[:240]
    clean_ticket = (ticket_ref or "").strip()[:64]
    job_ids: list[int] = []
    ts = now()
    for aid in clean_ids:
        asset = _get_scoped_asset(aid, allowed)
        if not asset:
            raise HTTPException(404, f"asset #{aid} not found")
        pol = q("SELECT * FROM agent_script_hosts WHERE asset_id=?", (aid,), one=True)
        if not pol or int(pol.get("enabled") or 0) != 1:
            raise HTTPException(400, f"script execution is not enabled on {asset['name']} (opt in the host first)")
        if is_custom and int(pol.get("allow_custom") or 0) != 1:
            raise HTTPException(400, f"custom scripts are disabled on {asset['name']} (enable allow_custom on host policy)")
        eff_timeout = validate_timeout(sc["timeout_sec"], cap=int(pol.get("max_timeout_sec") or 120))
        status = "pending" if needs_two_person else "approved"
        approved_by = "" if needs_two_person else u["username"]
        approved_ts = "" if needs_two_person else ts
        jid = ex(
            "INSERT INTO agent_script_jobs(org_id,asset_id,script_id,script_slug,script_name,platform,risk_tier,script_sha256,script_body,timeout_sec,reason,ticket_ref,status,requested_by,requested_ts,approved_by,approved_ts) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                asset.get("org_id"),
                aid,
                int(sc["id"]),
                sc["slug"],
                sc["name"],
                sc["platform"],
                sc["risk_tier"],
                sc["sha256"],
                sc["body"],
                eff_timeout,
                clean_reason,
                clean_ticket,
                status,
                u["username"],
                ts,
                approved_by,
                approved_ts,
            ),
        )
        if status == "approved":
            sig = sign_script_job(jid, aid, int(sc["id"]), sc["sha256"], approved_by, approved_ts)
            ex("UPDATE agent_script_jobs SET signature=? WHERE id=?", (sig, jid))
        audit(
            u,
            f"agent-scripts job #{jid} {status}: host={asset['name']} script={sc['slug']} sha256={sc['sha256'][:12]} ticket={clean_ticket}",
        )
        job_ids.append(jid)
    return job_ids


def approve_script_job(u, job_id: int, note: str = "") -> None:
    if not _can_approve(u):
        raise HTTPException(403, "insufficient permissions to approve script jobs")
    job = q("SELECT * FROM agent_script_jobs WHERE id=?", (int(job_id),), one=True)
    if not job or not _get_scoped_asset(int(job["asset_id"]), _allowed_orgs(u)):
        raise HTTPException(404, "script job not found")
    if job["status"] != "pending":
        raise HTTPException(409, f"job #{job_id} is '{job['status']}', not pending")
    if (job["requested_by"] or "").strip().lower() == (u["username"] or "").strip().lower():
        raise HTTPException(403, "two-person approval required: requester cannot approve their own script job")
    ts = now()
    sig = sign_script_job(
        int(job["id"]),
        int(job["asset_id"]),
        int(job["script_id"]),
        str(job["script_sha256"]),
        u["username"],
        ts,
    )
    ex(
        "UPDATE agent_script_jobs SET status='approved', approved_by=?, approved_ts=?, decision_note=?, signature=? WHERE id=?",
        (u["username"], ts, (note or "").strip()[:240], sig, int(job_id)),
    )
    audit(u, f"agent-scripts job #{job_id} approved: script={job['script_slug']} host_id={job['asset_id']}")


def reject_script_job(u, job_id: int, note: str = "") -> None:
    if not _can_approve(u):
        raise HTTPException(403, "insufficient permissions to reject script jobs")
    job = q("SELECT * FROM agent_script_jobs WHERE id=?", (int(job_id),), one=True)
    if not job or not _get_scoped_asset(int(job["asset_id"]), _allowed_orgs(u)):
        raise HTTPException(404, "script job not found")
    if job["status"] != "pending":
        raise HTTPException(409, f"job #{job_id} is '{job['status']}', not pending")
    ex(
        "UPDATE agent_script_jobs SET status='rejected', rejected_by=?, rejected_ts=?, decision_note=? WHERE id=?",
        (u["username"], now(), (note or "").strip()[:240], int(job_id)),
    )
    audit(u, f"agent-scripts job #{job_id} rejected: script={job['script_slug']} host_id={job['asset_id']}")


@router.get("/api/agent/scripts/pending")
def agent_scripts_pending(request: Request, x_agent_token: str = Header(default="")):
    _g, aid = agents.auth(x_agent_token, request.client.host if request.client else None)
    if not aid:
        raise HTTPException(401, "invalid agent token")
    pol = q("SELECT enabled FROM agent_script_hosts WHERE asset_id=?", (int(aid),), one=True)
    if not pol or int(pol.get("enabled") or 0) != 1:
        return JSONResponse({"jobs": []})
    rows = q(
        "SELECT * FROM agent_script_jobs WHERE asset_id=? AND status='approved' ORDER BY id ASC LIMIT 5",
        (int(aid),),
    )
    out = []
    ts = now()
    for r in rows:
        d = dict(r)
        if not verify_script_job_signature(d):
            continue
        if script_sha256(d["script_body"]) != d["script_sha256"]:
            continue
        ex("UPDATE agent_script_jobs SET status='dispatched', dispatched_ts=? WHERE id=?", (ts, int(d["id"])))
        out.append({
            "job_id": int(d["id"]),
            "script_slug": d["script_slug"],
            "script_name": d["script_name"],
            "platform": d["platform"],
            "sha256": d["script_sha256"],
            "timeout_sec": int(d["timeout_sec"] or 60),
            "body": d["script_body"],
        })
    return JSONResponse({"jobs": out})


@router.post("/api/agent/scripts/report")
async def agent_scripts_report(request: Request, x_agent_token: str = Header(default="")):
    _g, aid = agents.auth(x_agent_token, request.client.host if request.client else None)
    if not aid:
        raise HTTPException(401, "invalid agent token")
    data = await request.json()
    try:
        job_id = int(data.get("job_id"))
    except (TypeError, ValueError):
        raise HTTPException(400, "job_id required")
    job = q("SELECT * FROM agent_script_jobs WHERE id=? AND asset_id=?", (job_id, int(aid)), one=True)
    if not job:
        raise HTTPException(404, "script job not found for this agent")
    if job["status"] not in ("approved", "dispatched"):
        raise HTTPException(409, f"job #{job_id} is already '{job['status']}'")
    try:
        exit_code = int(data.get("exit_code", 1))
    except (TypeError, ValueError):
        exit_code = 1
    try:
        duration_ms = max(0, int(data.get("duration_ms", 0)))
    except (TypeError, ValueError):
        duration_ms = 0
    stdout = str(data.get("stdout") or "")[:MAX_STDOUT_CHARS]
    stderr = str(data.get("stderr") or "")[:MAX_STDERR_CHARS]
    final_status = "completed" if exit_code == 0 else "failed"
    ex(
        "UPDATE agent_script_jobs SET status=?, completed_ts=?, exit_code=?, stdout=?, stderr=?, duration_ms=? WHERE id=?",
        (final_status, now(), exit_code, stdout, stderr, duration_ms, job_id),
    )
    audit(
        {"username": f"agent:{aid}"},
        f"agent-scripts result #{job_id}: script={job['script_slug']} status={final_status} exit={exit_code} ms={duration_ms}",
    )
    try:
        from . import auto_evidence
        _arow = ten.q_raw("SELECT org_id FROM assets WHERE id=?", (int(aid),))
        _oid = int(job.get("org_id") or (_arow[0]["org_id"] if _arow and _arow[0].get("org_id") else 1))
        auto_evidence.emit_operational_evidence(
            org_id=_oid,
            event_type="agent_script_run",
            source_id=f"agent-script:{job_id}",
            title=f"Agent Script #{job_id}: {job['script_slug']} ({final_status})",
            summary=f"Asset #{aid} script={job['script_slug']} sha256={job['script_sha256'][:12]} exit={exit_code}",
            actor=f"agent:{aid}",
            controls=("CM-3", "CM-7", "AU-2"),
            payload={
                "job_id": job_id,
                "asset_id": int(aid),
                "script_slug": job["script_slug"],
                "sha256": job["script_sha256"],
                "status": final_status,
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "requested_by": job.get("requested_by") or "",
                "approved_by": job.get("approved_by") or "",
            },
        )
    except Exception:
        pass
    return JSONResponse({"ok": True, "job_id": job_id, "status": final_status})


@router.get("/api/agent-scripts/library")
def api_agent_scripts_library(u=Depends(user)):
    if not _can_view(u):
        raise HTTPException(403, "forbidden")
    return JSONResponse({"scripts": list_scripts(_allowed_orgs(u))})


@router.get("/api/agent-scripts/jobs")
def api_agent_scripts_jobs(u=Depends(user)):
    if not _can_view(u):
        raise HTTPException(403, "forbidden")
    assets = _scoped_assets(_allowed_orgs(u))
    amap = {int(a["id"]): a["name"] for a in assets}
    rows = []
    for r in q("SELECT * FROM agent_script_jobs ORDER BY id DESC LIMIT 200"):
        aid = int(r["asset_id"])
        if aid not in amap:
            continue
        d = dict(r)
        d["asset_name"] = amap[aid]
        d.pop("signature", None)
        d.pop("script_body", None)
        rows.append(d)
    return JSONResponse({"jobs": rows})


@router.get("/agent-scripts", response_class=HTMLResponse)
def page_agent_scripts(request: Request, msg: str = "", platform: str = "", u=Depends(user)):
    if not _can_view(u):
        raise HTTPException(403, "forbidden")
    allowed = _allowed_orgs(u)
    assets = _scoped_assets(allowed)
    amap = {int(a["id"]): a["name"] for a in assets}
    scripts = list_scripts(allowed)
    if platform in ("linux", "windows"):
        scripts_view = [s for s in scripts if s["platform"] == platform]
    else:
        scripts_view = scripts
    pol_rows = q("SELECT * FROM agent_script_hosts ORDER BY asset_id")
    pol_map = {int(r["asset_id"]): dict(r) for r in pol_rows if int(r["asset_id"]) in amap}
    host_rows = []
    for a in assets:
        aid = int(a["id"])
        p = pol_map.get(aid) or {}
        host_rows.append({
            "asset_id": aid,
            "name": a["name"],
            "os": a.get("os") or "",
            "enabled": int(p.get("enabled") or 0),
            "allow_custom": int(p.get("allow_custom") or 0),
            "max_timeout_sec": int(p.get("max_timeout_sec") or 120),
            "notes": p.get("notes") or "",
            "updated_by": p.get("updated_by") or "",
        })
    enabled_hosts = [h for h in host_rows if h["enabled"] == 1]
    jobs = []
    for r in q("SELECT * FROM agent_script_jobs ORDER BY id DESC LIMIT 100"):
        aid = int(r["asset_id"])
        if aid not in amap:
            continue
        d = dict(r)
        d["asset_name"] = amap[aid]
        d["can_self_approve"] = (d["requested_by"] or "").lower() != (u["username"] or "").lower()
        jobs.append(d)
    return render(
        request,
        "agent_scripts.html",
        u,
        msg=msg,
        platform_filter=platform,
        scripts=scripts_view,
        all_scripts=scripts,
        builtin_count=sum(1 for s in scripts if int(s.get("builtin") or 0) == 1),
        custom_count=sum(1 for s in scripts if int(s.get("builtin") or 0) == 0),
        host_rows=host_rows,
        enabled_hosts=enabled_hosts,
        jobs=jobs,
        can_run=_can_run(u),
        can_approve=_can_approve(u),
    )


@router.post("/agent-scripts/hosts")
def ui_set_host_policy(
    asset_id: int = Form(...),
    enabled: int = Form(0),
    allow_custom: int = Form(0),
    max_timeout_sec: int = Form(120),
    notes: str = Form(""),
    u=Depends(user),
):
    set_host_policy(u, asset_id, enabled=bool(enabled), allow_custom=bool(allow_custom), max_timeout_sec=max_timeout_sec, notes=notes)
    return go("/agent-scripts", "Updated host script policy")


@router.post("/agent-scripts/custom")
def ui_create_custom_script(
    slug: str = Form(...),
    name: str = Form(...),
    platform: str = Form("linux"),
    category: str = Form("custom"),
    risk_tier: str = Form("maintenance"),
    timeout_sec: int = Form(60),
    description: str = Form(""),
    body: str = Form(...),
    u=Depends(user),
):
    try:
        sid = create_custom_script(u, slug, name, platform, body, category=category, risk_tier=risk_tier, description=description, timeout_sec=timeout_sec)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return go("/agent-scripts", f"Saved custom script #{sid}")


@router.post("/agent-scripts/custom/{script_id}/update")
def ui_update_custom_script(
    script_id: int,
    name: str = Form(...),
    category: str = Form("custom"),
    risk_tier: str = Form("maintenance"),
    timeout_sec: int = Form(60),
    description: str = Form(""),
    body: str = Form(...),
    u=Depends(user),
):
    try:
        update_custom_script(u, script_id, name, body, category=category, risk_tier=risk_tier, description=description, timeout_sec=timeout_sec)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return go("/agent-scripts", f"Updated custom script #{script_id}")


@router.post("/agent-scripts/custom/{script_id}/delete")
def ui_delete_custom_script(script_id: int, u=Depends(user)):
    delete_custom_script(u, script_id)
    return go("/agent-scripts", f"Deleted custom script #{script_id}")


@router.post("/agent-scripts/run")
async def ui_run_script(request: Request, u=Depends(user)):
    form = await request.form()
    try:
        script_id = int(form.get("script_id") or 0)
    except (TypeError, ValueError):
        raise HTTPException(400, "script_id required")
    raw_ids = form.getlist("asset_ids")
    if not raw_ids and form.get("asset_id"):
        raw_ids = [form.get("asset_id")]
    try:
        jids = request_script_run(
            u,
            script_id,
            [int(x) for x in raw_ids if str(x).strip().isdigit()],
            reason=str(form.get("reason") or ""),
            ticket_ref=str(form.get("ticket_ref") or ""),
        )
    except ValueError as e:
        raise HTTPException(400, str(e))
    return go("/agent-scripts", f"Queued {len(jids)} script job(s)")


@router.post("/agent-scripts/jobs/{job_id}/approve")
def ui_approve_script_job(job_id: int, decision_note: str = Form(""), u=Depends(user)):
    approve_script_job(u, job_id, note=decision_note)
    return go("/agent-scripts", f"Approved script job #{job_id}")


@router.post("/agent-scripts/jobs/{job_id}/reject")
def ui_reject_script_job(job_id: int, decision_note: str = Form(""), u=Depends(user)):
    reject_script_job(u, job_id, note=decision_note)
    return go("/agent-scripts", f"Rejected script job #{job_id}")


def audit_agent_script_guard(max_timeout_limit: int = 600) -> dict:
    """NIST SP 800-53 CM-7 / AC-5 / SI-7 & CIS Controls v8 Signed Remote Agent Script Execution & SoD Guardrail Auditor."""
    from datetime import datetime, timezone

    now_iso = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    max_timeout_limit = max(30, min(int(max_timeout_limit or 600), 3600))

    try:
        scripts = q("SELECT id, slug, name, risk_tier, body, sha256 FROM agent_scripts")
    except Exception:
        scripts = []
    try:
        hosts = q("SELECT id, asset_id, enabled, allow_custom, max_timeout_sec FROM agent_script_hosts")
    except Exception:
        hosts = []
    try:
        jobs = q("SELECT id, asset_id, script_slug, risk_tier, status, requested_by, approved_by FROM agent_script_jobs ORDER BY id DESC LIMIT 200")
    except Exception:
        jobs = []

    findings: list[dict] = []
    penalty = 0

    def _add(severity: str, control: str, code: str, resource: str, detail: str, remediation: str):
        nonlocal penalty
        weights = {"critical": 15, "high": 10, "medium": 5, "low": 2}
        penalty += weights.get(severity, 2)
        findings.append(
            {
                "severity": severity,
                "control": control,
                "code": code,
                "resource": resource,
                "detail": detail,
                "remediation": remediation,
            }
        )

    for sc in scripts:
        body = str(sc.get("body") or "")
        stored = str(sc.get("sha256") or "").strip().lower()
        actual = hashlib.sha256(body.encode("utf-8")).hexdigest().lower()
        if stored and actual != stored:
            _add(
                "critical",
                "NIST SI-7 / CM-7",
                "AGENT_SCRIPT_SHA256_MISMATCH",
                f"agent_script:{sc.get('id')}:{sc.get('slug')}",
                f"Agent script '{sc.get('slug')}' body SHA-256 does not match its recorded integrity hash.",
                "Quarantine the script immediately, verify git/catalog provenance, and re-sign only after review.",
            )

    for h in hosts:
        if int(h.get("enabled") or 0):
            if int(h.get("allow_custom") or 0):
                _add(
                    "high",
                    "NIST CM-7 / AC-6",
                    "AGENT_SCRIPT_CUSTOM_EXEC_ENABLED",
                    f"agent_script_host:asset:{h.get('asset_id')}",
                    f"Asset #{h.get('asset_id')} permits arbitrary ad-hoc custom script execution (allow_custom=1).",
                    "Restrict host to signed, catalog-approved scripts by setting allow_custom=0.",
                )
            if int(h.get("max_timeout_sec") or 120) > max_timeout_limit:
                _add(
                    "medium",
                    "NIST SC-5 / CM-7",
                    "AGENT_SCRIPT_EXCESSIVE_TIMEOUT",
                    f"agent_script_host:asset:{h.get('asset_id')}",
                    f"Asset #{h.get('asset_id')} allows script timeout of {h.get('max_timeout_sec')}s (limit {max_timeout_limit}s).",
                    f"Cap max_timeout_sec at <= {max_timeout_limit}s to bound runaway remote execution.",
                )

    for j in jobs:
        req = str(j.get("requested_by") or "").strip().lower()
        app = str(j.get("approved_by") or "").strip().lower()
        if req and app and req == app:
            _add(
                "critical",
                "NIST AC-5 / CM-3",
                "AGENT_SCRIPT_SOD_SELF_APPROVAL",
                f"agent_script_job:{j.get('id')}",
                f"Remote script job #{j.get('id')} ({j.get('script_slug')}) was self-approved by '{req}', violating two-person SoD.",
                "Enforce distinct requester and approver roles for all mutating remote script executions.",
            )

    score = max(0, min(100, 100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    sev_counts = {
        s: sum(1 for f in findings if f["severity"] == s)
        for s in ("critical", "high", "medium", "low")
    }

    return {
        "audited_at": now_iso,
        "frameworks": [
            "NIST SP 800-53 CM-7 / AC-5 / SI-7",
            "CIS Controls v8 Signed Administrative Execution",
            "SOC 2 CC8.1 Two-Person Script Approval",
        ],
        "thresholds": {
            "max_timeout_limit": max_timeout_limit,
        },
        "summary": {
            "score": score,
            "grade": grade,
            "scripts_audited": len(scripts),
            "hosts_configured": len(hosts),
            "jobs_audited": len(jobs),
            "findings_total": len(findings),
            "severity_counts": sev_counts,
        },
        "findings": findings,
    }


def _agent_script_guard_markdown(report: dict) -> str:
    s = report["summary"]
    lines = [
        "# Signed Remote Agent Script Execution & SoD Guardrail Audit",
        "",
        f"- **Audited At:** {report['audited_at']}",
        f"- **Score:** {s['score']}/100 (Grade {s['grade']})",
        f"- **Scope:** scripts={s['scripts_audited']}, hosts={s['hosts_configured']}, jobs={s['jobs_audited']}",
        f"- **Findings:** {s['findings_total']} total (critical: {s['severity_counts']['critical']}, high: {s['severity_counts']['high']}, medium: {s['severity_counts']['medium']}, low: {s['severity_counts']['low']})",
        "",
        "## Findings",
        "",
        "| Severity | Control | Code | Resource | Detail |",
        "|---|---|---|---|---|",
    ]
    for f in report["findings"]:
        lines.append(f"| {f['severity']} | {f['control']} | {f['code']} | {f['resource']} | {f['detail']} |")
    if not report["findings"]:
        lines.append("| clean | CM-7 / SI-7 | CLEAN | agent_scripts | Zero SHA-256 tamper events, ad-hoc custom-exec hosts, or SoD self-approvals |")
    return chr(10).join(lines) + chr(10)


@router.get("/api/v1/compliance/agent-script-guard-audit")
def api_agent_script_guard_audit(request: Request, max_timeout_limit: int = 600, format: str = "json"):
    from fastapi.responses import JSONResponse, PlainTextResponse
    from ..main import require
    from . import apiq

    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.lower().startswith("bearer "):
        apiq.authenticate(request, "compliance:read")
    else:
        u = user(request)
        require(u, "Admin", "ISSO", "Auditor", "Server", "Network")

    report = audit_agent_script_guard(max_timeout_limit=max_timeout_limit)
    if str(format or "").lower() in ("md", "markdown"):
        return PlainTextResponse(_agent_script_guard_markdown(report), media_type="text/markdown; charset=utf-8")
    return JSONResponse(report)

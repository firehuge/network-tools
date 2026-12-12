#!/usr/bin/env bash
# Matt's Master IT Tool (MMIT) agent installer: Ubuntu/Debian, RHEL/Rocky/Alma/Fedora, other systemd Linux.
# Idempotent: re-run to upgrade. Migrates an old 'itops-agent' install (keeps its enrolled key).
# NEVER run on firewalls/appliances (Palo Alto, FortiGate, F5, Gigamon, ExtraHop): those are monitored agentlessly.
# Usage: curl -fsSL [-k] $MMIT_SERVER/agent/download/linux | sudo MMIT_SERVER=https://x MMIT_TOKEN=enr_... [MMIT_INSECURE=1] [MMIT_ENABLE_PATCHING=1] bash
# MMIT_ENABLE_PATCHING=1 (opt-in, off by default) adds a root-owned patch helper (mmit-agent-patch.path/.service) so MMIT can run an
# admin-approved 'Queue patch run'. Without it the agent stays read-only (inventory, pending updates, dry-run only).
set -euo pipefail
MMIT_SERVER="${MMIT_SERVER:-${ITOPS_SERVER:-}}"; MMIT_TOKEN="${MMIT_TOKEN:-${ITOPS_TOKEN:-}}"; INSECURE="${MMIT_INSECURE:-${ITOPS_INSECURE:-0}}"
[ -n "$MMIT_SERVER" ] || { echo "set MMIT_SERVER"; exit 1; }
MMIT_TOKEN="$(printf '%s' "$MMIT_TOKEN" | tr -d '[:space:]')"   # pasted from Windows/PowerShell: drop stray CR/LF/spaces
K=""; FLAG=""; [ "$INSECURE" = "1" ] && K="-k" && FLAG="--insecure"
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }
if ! command -v python3 >/dev/null; then
  if command -v apt-get >/dev/null; then apt-get update -y && apt-get install -y python3
  elif command -v dnf >/dev/null; then dnf install -y python3
  elif command -v yum >/dev/null; then yum install -y python3
  else echo "python3 required"; exit 1; fi
fi
id mmit-agent &>/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin mmit-agent
# 2.4.0: the non-root agent user owns its script folder so an admin-clicked agent_update can swap the script atomically (still never root).
install -d -m 0755 -o mmit-agent -g mmit-agent /opt/mmit-agent; install -d -m 0700 -o mmit-agent /etc/mmit-agent
# migrate legacy itops-agent
if systemctl list-unit-files 2>/dev/null | grep -q '^itops-agent.service'; then systemctl disable --now itops-agent || true; rm -f /etc/systemd/system/itops-agent.service; fi
if [ -s /etc/itops-agent/agent.key ] && [ ! -s /etc/mmit-agent/agent.key ]; then install -m 0600 -o mmit-agent /etc/itops-agent/agent.key /etc/mmit-agent/agent.key; fi
curl -fsSL $K "$MMIT_SERVER/agent/download/py" -o /opt/mmit-agent/mmit_agent.py && chmod 0755 /opt/mmit-agent/mmit_agent.py && chown mmit-agent:mmit-agent /opt/mmit-agent/mmit_agent.py
if [ ! -s /etc/mmit-agent/agent.key ]; then
  [ -n "$MMIT_TOKEN" ] || { echo "set MMIT_TOKEN (enrollment token from Add Agent)"; exit 1; }
  runuser -u mmit-agent -- python3 /opt/mmit-agent/mmit_agent.py --server "$MMIT_SERVER" --enroll "$MMIT_TOKEN" --key-file /etc/mmit-agent/agent.key --once $FLAG \
    || { echo "MMIT agent NOT installed: enrollment failed (see message above). No service was created; fix the cause and re-run." >&2; exit 1; }
fi
cat > /etc/systemd/system/mmit-agent.service <<UNIT
[Unit]
Description=Matt's Master IT Tool (MMIT) agent
After=network-online.target
Wants=network-online.target
[Service]
User=mmit-agent
ExecStart=/usr/bin/python3 /opt/mmit-agent/mmit_agent.py --server $MMIT_SERVER --key-file /etc/mmit-agent/agent.key --interval 60 $FLAG
Restart=always
RestartSec=10
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/etc/mmit-agent /opt/mmit-agent
StateDirectory=mmit-agent
CacheDirectory=mmit-agent
[Install]
WantedBy=multi-user.target
UNIT
if [ "${MMIT_ENABLE_PATCHING:-0}" = "1" ] || [ -f /etc/systemd/system/mmit-agent-patch.path ]; then
  # The root helper runs its own root-owned copy (/usr/local/lib/mmit-agent), never the agent-writable /opt/mmit-agent script.
  # Agent self-updates do not touch it; re-running this installer refreshes it.
  install -d -m 0755 -o root -g root /usr/local/lib/mmit-agent
  install -m 0755 -o root -g root /opt/mmit-agent/mmit_agent.py /usr/local/lib/mmit-agent/mmit_agent_patch.py
  install -d -m 0700 -o mmit-agent /etc/mmit-agent/patch
  cat > /etc/systemd/system/mmit-agent-patch.path <<UNIT
[Unit]
Description=MMIT agent patch requests (admin-approved patch runs from MMIT)
[Path]
PathExists=/etc/mmit-agent/patch/request.json
[Install]
WantedBy=multi-user.target
UNIT
  cat > /etc/systemd/system/mmit-agent-patch.service <<UNIT
[Unit]
Description=MMIT agent patch run (root helper; fixed apt-get/dnf upgrade commands only)
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /usr/local/lib/mmit-agent/mmit_agent_patch.py --server $MMIT_SERVER --key-file /etc/mmit-agent/agent.key --patch-helper
TimeoutStartSec=2h
UNIT
  systemctl daemon-reload && systemctl enable --now mmit-agent-patch.path >/dev/null
  [ "${MMIT_ENABLE_PATCHING:-0}" = "1" ] || echo "Patch helper was already installed: kept, now runs a root-owned copy. To remove: systemctl disable --now mmit-agent-patch.path; rm /etc/systemd/system/mmit-agent-patch.*"
fi
systemctl daemon-reload && systemctl enable mmit-agent >/dev/null && systemctl restart mmit-agent
echo "MMIT agent installed and running (systemctl status mmit-agent)."

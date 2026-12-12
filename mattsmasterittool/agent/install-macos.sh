#!/usr/bin/env bash
# MMIT agent installer for macOS (uses /usr/bin/python3 from Xcode CLT). Idempotent.
set -euo pipefail
MMIT_SERVER="${MMIT_SERVER:-${ITOPS_SERVER:-}}"; MMIT_TOKEN="${MMIT_TOKEN:-${ITOPS_TOKEN:-}}"; [ -n "$MMIT_SERVER" ] || { echo "set MMIT_SERVER"; exit 1; }
K=""; FLAG=""; [ "${MMIT_INSECURE:-0}" = "1" ] && K="-k" && FLAG="--insecure"
D=/Library/MMITAgent; mkdir -p "$D"; chmod 700 "$D"
curl -fsSL $K "$MMIT_SERVER/agent/download/py" -o "$D/mmit_agent.py"
[ -s "$D/agent.key" ] || /usr/bin/python3 "$D/mmit_agent.py" --server "$MMIT_SERVER" --enroll "${MMIT_TOKEN:?set MMIT_TOKEN}" --key-file "$D/agent.key" --once $FLAG
P=/Library/LaunchDaemons/local.mmit.agent.plist
cat > $P <<PL
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>local.mmit.agent</string><key>ProgramArguments</key><array><string>/usr/bin/python3</string><string>$D/mmit_agent.py</string>
<string>--server</string><string>$MMIT_SERVER</string><string>--key-file</string><string>$D/agent.key</string>$( [ -n "$FLAG" ] && echo "<string>--insecure</string>")</array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>
PL
launchctl unload $P 2>/dev/null || true; launchctl load -w $P
echo "MMIT agent installed (launchd local.mmit.agent)."

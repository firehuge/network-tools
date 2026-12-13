#!/usr/bin/env bash
# MMIT agent installer for macOS (uses /usr/bin/python3 from Xcode CLT). Idempotent.
set -euo pipefail
MMIT_SERVER="${MMIT_SERVER:-${ITOPS_SERVER:-}}"; MMIT_TOKEN="${MMIT_TOKEN:-${ITOPS_TOKEN:-}}"; [ -n "$MMIT_SERVER" ] || { echo "set MMIT_SERVER"; exit 1; }
K=""; FLAG=""; [ "${MMIT_INSECURE:-0}" = "1" ] && K="-k" && FLAG="--insecure"
D=/Library/MMITAgent; mkdir -p "$D"; chmod 700 "$D"
# Pinned TLS: MMIT_CA_SHA256=<sha256 of MMIT's certificate> (same as Linux). Offline bundle: run next to mmit_agent.py / ca.pem.
B="$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" 2>/dev/null && pwd)"; [ -f "$B/mmit_agent.py" ] || B=""
CA_SHA="$(printf '%s' "${MMIT_CA_SHA256:-}" | tr -d ' :[:space:]' | tr 'A-F' 'a-f')"
if [ -n "$CA_SHA" ]; then
  T="$(mktemp)"; if [ -n "${MMIT_CA_FILE:-}" ]; then cp "$MMIT_CA_FILE" "$T"; elif [ -n "$B" ] && [ -s "$B/ca.pem" ]; then cp "$B/ca.pem" "$T"; else curl -fsS -k "$MMIT_SERVER/agent/download/ca.pem" -o "$T"; fi
  GOT="$(/usr/bin/python3 -c 'import ssl,hashlib,sys; print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(open(sys.argv[1]).read())).hexdigest())' "$T" 2>/dev/null || true)"
  [ "$GOT" = "$CA_SHA" ] || { echo "MMIT agent NOT installed: certificate SHA-256 ${GOT:-unreadable} does not match MMIT_CA_SHA256 $CA_SHA" >&2; rm -f "$T"; exit 1; }
  install -m 0644 "$T" "$D/ca.pem"; rm -f "$T"; K=""; FLAG="--ca-file $D/ca.pem"
fi
if [ -n "$B" ]; then cp "$B/mmit_agent.py" "$D/mmit_agent.py"
elif [ -n "$CA_SHA" ]; then /usr/bin/python3 -c 'import ssl,sys,urllib.request
c=ssl.create_default_context(cafile=sys.argv[3]); c.check_hostname=False
open(sys.argv[2],"wb").write(urllib.request.urlopen(sys.argv[1],context=c,timeout=60).read())' "$MMIT_SERVER/agent/download/py" "$D/mmit_agent.py" "$D/ca.pem"
else curl -fsSL $K "$MMIT_SERVER/agent/download/py" -o "$D/mmit_agent.py"; fi
[ -s "$D/agent.key" ] || /usr/bin/python3 "$D/mmit_agent.py" --server "$MMIT_SERVER" --enroll "${MMIT_TOKEN:?set MMIT_TOKEN}" --key-file "$D/agent.key" --once $FLAG
P=/Library/LaunchDaemons/local.mmit.agent.plist
cat > $P <<PL
<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>Label</key><string>local.mmit.agent</string><key>ProgramArguments</key><array><string>/usr/bin/python3</string><string>$D/mmit_agent.py</string>
<string>--server</string><string>$MMIT_SERVER</string><string>--key-file</string><string>$D/agent.key</string>$( for a in $FLAG; do echo "<string>$a</string>"; done )</array>
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>
PL
launchctl unload $P 2>/dev/null || true; launchctl load -w $P
echo "MMIT agent installed (launchd local.mmit.agent)."

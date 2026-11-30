#!/bin/sh
# Download Pebble (Let's Encrypt's ACME test server) for the integration test: scripts/get-pebble.sh ./.pebble
set -eu
DEST=${1:-./.pebble}; VER=${PEBBLE_VERSION:-v2.10.3}; mkdir -p "$DEST/certs"
for b in pebble pebble-challtestsrv; do
  curl -fsSL "https://github.com/letsencrypt/pebble/releases/download/$VER/$b-linux-amd64.tar.gz" | tar xz -C "$DEST"
  find "$DEST" -type f -name "$b" -path "*linux*" -exec mv {} "$DEST/$b" \; ; chmod +x "$DEST/$b"
done
for f in cert.pem key.pem; do curl -fsSL "https://raw.githubusercontent.com/letsencrypt/pebble/$VER/test/certs/localhost/$f" -o "$DEST/certs/$f"; done
curl -fsSL "https://raw.githubusercontent.com/letsencrypt/pebble/$VER/test/certs/pebble.minica.pem" -o "$DEST/certs/minica.pem"
echo "export ACR_PEBBLE_DIR=$(cd "$DEST" && pwd)"

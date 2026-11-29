#!/bin/bash
# Build the FCT Barracuda CloudGen Firewall bundle (CGF 8.x / 9.x, stand-alone box with the REST API enabled).
# Read-only: GETs only. The API token comes from the environment (CGF_TOKEN) and is never written to the output.
# Usage: CGF_TOKEN=... barracuda-export.sh <box-ip> [ssh-target] > fct-barracuda.json
#   <ssh-target> (for example root@<box-ip>) adds the box addresses and routes from `ip -j addr` / `ip -j route`;
#   without it the bundle has no interfaces and rule zones cannot be derived.
# The optional "vpn" list is FCT's own shape (see docs/BARRACUDA.md); fill it from the site-to-site tunnel settings.
# Doc-inferred (no Barracuda in the FCT lab): check the output with jq before you convert it.
set -euo pipefail
BOX="$1"; SSHT="${2:-}"; : "${CGF_TOKEN:?set CGF_TOKEN}"
G() { curl -fsSk -H "X-API-Token: ${CGF_TOKEN}" "https://${BOX}:8443/rest/config/v1/forwarding-firewall/$1"; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
G "objects/networks?expand=true" > "$TMP/net.json"
G "objects/services?expand=true" > "$TMP/svc.json"
G "objects/connections?expand=true" > "$TMP/con.json" || echo '{"objects":[]}' > "$TMP/con.json"
G "rules?expand=true" > "$TMP/rules.json"
G "rules/lists" > "$TMP/lists.json" || echo '{"lists":[]}' > "$TMP/lists.json"
echo '{}' > "$TMP/l.json"
for L in $(jq -r '(.lists // [])[] | if type == "string" then . else .name end' "$TMP/lists.json"); do
  G "rules/lists/${L}?expand=true" > "$TMP/one.json"
  jq --arg n "$L" --slurpfile r "$TMP/one.json" '. + {($n): ($r[0].rules // $r[0].objects // [])}' "$TMP/l.json" > "$TMP/l2.json" && mv "$TMP/l2.json" "$TMP/l.json"
done
if [ -n "$SSHT" ]; then ssh "$SSHT" 'ip -j addr show' > "$TMP/addr.json"; ssh "$SSHT" 'ip -j route show' > "$TMP/route.json"; ssh "$SSHT" 'hostname' > "$TMP/host.txt"
else echo '[]' > "$TMP/addr.json"; echo '[]' > "$TMP/route.json"; echo "$BOX" > "$TMP/host.txt"; fi
jq -n --slurpfile n "$TMP/net.json" --slurpfile s "$TMP/svc.json" --slurpfile c "$TMP/con.json" --slurpfile r "$TMP/rules.json" --slurpfile l "$TMP/l.json" \
  --slurpfile a "$TMP/addr.json" --slurpfile rt "$TMP/route.json" --rawfile h "$TMP/host.txt" '{
  fct_bundle: "barracuda-cgf",
  box: { hostname: ($h | rtrimstr("\n")), addresses: $a[0], routes: $rt[0] },
  firewall: { objects: { networks: ($n[0].objects // $n[0].networks // []), services: ($s[0].objects // $s[0].services // []), connections: ($c[0].objects // $c[0].connections // []) },
              rules: ($r[0].rules // $r[0].objects // []), lists: $l[0] },
  vpn: [] }'

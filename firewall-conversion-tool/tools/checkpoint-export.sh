#!/bin/bash
# Build the FCT Check Point bundle on a Check Point Management Server (expert mode, R80.40+ / R81.x).
# Read-only: uses mgmt_cli with a read-only login (-r true on the server itself). No secrets are exported by the API.
# Usage: checkpoint-export.sh <gateway-name> <policy-package> [domain] > fct-checkpoint.json
# Then add the gateway's Gaia config:  clish -c "show configuration"  (run on the gateway) as the "gaia" string:
#   jq --rawfile g gaia.txt '.gaia = $g' fct-checkpoint.json > fct-checkpoint-full.json
# Doc-inferred (no Check Point in the FCT lab): check the output with jq before you convert it.
set -euo pipefail
GW="$1"; PKG="$2"; DOM="${3:-}"
M() { if [ -n "$DOM" ]; then mgmt_cli -r true -d "$DOM" "$@" --format json; else mgmt_cli -r true "$@" --format json; fi; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
# rulebase pages (limit 500 per call)
page() { # $1 = command, $2 = layer name, $3 = out
  local off=0 total=1; echo '[]' > "$3"
  while [ "$off" -lt "$total" ]; do
    M "$1" name "$2" package "$PKG" offset "$off" limit 500 details-level full use-object-dictionary true > "$TMP/p.json"
    total=$(jq '.total // 0' "$TMP/p.json"); jq -s '.[0] + [.[1]]' "$3" "$TMP/p.json" > "$TMP/m.json" && mv "$TMP/m.json" "$3"
    off=$((off + 500)); [ "$total" -eq 0 ] && break
  done
}
M show package name "$PKG" details-level full > "$TMP/pkg.json"
jq -r '."access-layers"[].name' "$TMP/pkg.json" > "$TMP/layers.txt"
: > "$TMP/all-layers.txt"; cp "$TMP/layers.txt" "$TMP/todo.txt"
# ordered layers plus every inline layer they reference
while [ -s "$TMP/todo.txt" ]; do
  L=$(head -1 "$TMP/todo.txt"); sed -i 1d "$TMP/todo.txt"; grep -qxF "$L" "$TMP/all-layers.txt" && continue; echo "$L" >> "$TMP/all-layers.txt"
  page show-access-rulebase "$L" "$TMP/layer-$(echo "$L" | md5sum | cut -c1-8).json"
  jq -r '.[] | [.. | objects | select(has("inline-layer")) | ."inline-layer"] as $u | ."objects-dictionary"[] | select(.uid as $x | $u | index($x)) | .name' "$TMP/layer-$(echo "$L" | md5sum | cut -c1-8).json" >> "$TMP/todo.txt" || true
done
LAYERS=$(while read -r L; do f="$TMP/layer-$(echo "$L" | md5sum | cut -c1-8).json"; M show access-layer name "$L" > "$TMP/meta.json"
  jq --arg n "$L" --slurpfile m "$TMP/meta.json" '{name: $n, uid: $m[0].uid, "implicit-cleanup-action": $m[0]."implicit-cleanup-action", rulebase: [.[].rulebase[]], "objects-dictionary": ([.[]."objects-dictionary"[]] | unique_by(.uid))}' "$f"; done < "$TMP/all-layers.txt" | jq -s .)
M show nat-rulebase package "$PKG" details-level full use-object-dictionary true limit 500 > "$TMP/nat.json"
M show simple-gateway name "$GW" details-level full > "$TMP/gw.json" 2>/dev/null || M show simple-cluster name "$GW" details-level full > "$TMP/gw.json"
# objects with automatic NAT, interoperable devices, VPN communities and the VPN domain groups
M show-hosts details-level full limit 500 > "$TMP/hosts.json"; M show-networks details-level full limit 500 > "$TMP/nets.json"; M show-address-ranges details-level full limit 500 > "$TMP/ranges.json"
M show-groups details-level full limit 500 > "$TMP/groups.json"; M show-objects type interoperable-device details-level full limit 500 > "$TMP/interop.json"
M show-vpn-communities-star details-level full limit 500 > "$TMP/star.json"; M show-vpn-communities-meshed details-level full limit 500 > "$TMP/mesh.json"
jq -n --arg gw "$GW" --arg pkg "$PKG" --argjson layers "$LAYERS" --slurpfile lnames "$TMP/pkg.json" --slurpfile nat "$TMP/nat.json" --slurpfile g "$TMP/gw.json" \
  --slurpfile h "$TMP/hosts.json" --slurpfile n "$TMP/nets.json" --slurpfile r "$TMP/ranges.json" --slurpfile gr "$TMP/groups.json" --slurpfile i "$TMP/interop.json" --slurpfile s "$TMP/star.json" --slurpfile m "$TMP/mesh.json" \
  '{"fct-checkpoint-bundle": 1, gateway: $gw, "policy-package": {name: $pkg, "access-layers": [$lnames[0]."access-layers"[].name]},
    objects: ([$g[0]] + $h[0].objects + $n[0].objects + $r[0].objects + $gr[0].objects + $i[0].objects + $s[0].objects + $m[0].objects),
    "access-layers": $layers, "nat-rulebase": $nat[0], gaia: ""}'
